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

use crate::{ConnectionError, Side};
use super::{
    PathStats, RateSampler, delivery_rate,
    mtud::MtuDiscovery,
    pacing::Pacer,
    spaces::{PacketNumberSpace, SentPacket},
};
use crate::{
    ConnectionId, Duration, FourTuple, Instant, PathConfig, TIMER_GRANULARITY, TransportErrorCode,
    VarInt,
    cid_queue::CidQueue,
    coding, congestion,
    frame::{PathStatus, Status},
    packet::Epoch,
    token::ResetToken,
};

#[cfg(feature = "qlog")]
use qlog::events::quic::MetricsUpdated;

#[cfg(feature = "recv-ts")]
use crate::conn::ack_recv_timestamp::AckTimestampBuilder;
use crate::conn::cid_state::CidState;

/// A unique identifier for a network path.
///
/// `PathId` values cannot be constructed directly. They are obtained from the API, e.g. via
/// [`PathId::INITIAL`], [`Connection::paths()`], or path-related events.
///
/// [`Connection::paths()`]: crate::Connection::paths
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct PathId(pub(crate) u32);

mod sealed {
    use super::PathId;
    pub trait Sealed {}
    impl Sealed for PathId {}
    impl Sealed for u32 {}
}

/// A value usable as a path identifier: a raw `u32`, or an existing [`PathId`]
///
/// This yields only the raw identifier number, never a [`PathId`]. The connection validates
/// the number and issues the handle, so a [`PathId`] naming a path that does not exist can
/// never be constructed outside this crate.
pub trait IntoPathId: sealed::Sealed {
    /// The raw path-identifier number
    fn as_raw(&self) -> u32;
}

impl IntoPathId for PathId {
    fn as_raw(&self) -> u32 {
        self.0
    }
}

impl IntoPathId for u32 {
    fn as_raw(&self) -> u32 {
        *self
    }
}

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
pub(crate) struct PathState {
    /// State of locally generated connection IDs for this path
    pub(crate) local_cid: CidState,
    /// Queue of remote connection IDs available for use on this path
    pub(crate) rem_cid: CidQueue,
    /// Packet number space(s) active on this path
    space: PathSpace,
    /// Network-level state of this path
    pub(crate) data: PathDataState,
    /// Previous path data retained during a connection migration
    pub(crate) prev: Option<(ConnectionId, PathData)>,
    /// Whether the most recently received packet had an ECN codepoint set for this path
    pub(crate) receiving_ecn: bool,
    /// Whether this path's idle timer should be reset the next time an ack-eliciting packet is sent on it
    ///
    /// Set when a packet is received and processed on this path, then taken when the next
    /// ack-eliciting packet is sent, so the timer restarts at most once per received packet.
    pub(crate) permit_idle_reset: bool,
    /// Incremented every time we see a new path
    ///
    /// Stored separately from `path.generation` to account for aborted migrations
    pub(crate) migration_counter: u64,
    /// Reset tokens per-path for stateless reset detection
    ///
    /// Only one token is stored per path ID as only one active CID is supported per path.
    /// As soon as a new CID becomes active through rotation or retirement, the previously used
    /// CID is automatically retired.
    stateless_reset_token: Option<ResetToken>,
    pub(crate) stats: PathStats,
}

impl PathState {
    pub(crate) fn new(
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
    pub(crate) fn remove_in_flight(&mut self, packet: &SentPacket) {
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
    pub(crate) fn pns(&self, epoch: Epoch) -> &PacketNumberSpace {
        self.space.pns(epoch)
    }

    /// Returns a mutable reference to the [`PacketNumberSpace`] for the given epoch.
    pub(crate) fn pns_mut(&mut self, epoch: Epoch) -> &mut PacketNumberSpace {
        self.space.pns_mut(epoch)
    }

    /// Returns the [`PathData`] if the path is active, or `None` if it is still pending.
    pub(crate) fn data_and_pns_mut(
        &mut self,
        epoch: Epoch,
    ) -> (Option<&mut PathData>, &mut PacketNumberSpace) {
        (self.data.active_mut(), self.space.pns_mut(epoch))
    }

    /// Transitions the path space when an epoch's keys are discarded.
    pub(crate) fn discard_space(&mut self, epoch: Epoch) {
        self.space.discard(epoch);
    }

    /// Resets the Initial packet number space after receiving a Retry packet.
    pub(crate) fn retry(&mut self, now: Instant, rng: &mut (impl Rng + ?Sized)) {
        self.space.retry(now, rng);
    }

    /// Iterates over the epochs that have distinct packet number spaces for this path.
    pub(crate) fn iter_spaces(&self) -> impl Iterator<Item = Epoch> {
        self.space.live_epochs().iter().copied()
    }

    /// Returns `true` if this path has been fully initialised with network-level data.
    pub(crate) fn is_active(&self) -> bool {
        matches!(self.data, PathDataState::Active(_))
    }

    /// Per-path send obligations: frames that must go out on THIS path regardless of scheduler
    /// weighting (the multipath coordinator's liveness guarantee, replacing the old `priority_path`
    /// bypass). Returns `(acks, loss_probe, immediate_ack, ping, challenge, response)` for the Data
    /// space. Challenge covers both the active path and a migration `prev` path being validated.
    pub(crate) fn send_obligations(&self) -> (bool, bool, bool, bool, bool, bool) {
        let pns = self.pns(Epoch::Data);
        let (challenge, response) = self
            .data
            .active()
            .map_or((false, false), |d| {
                (d.challenge_pending, !d.path_responses.is_empty())
            });
        let prev_challenge = self.prev.as_ref().is_some_and(|(_, p)| p.challenge_pending);
        (
            pns.pending_acks.can_send(),
            pns.loss_probes > 0,
            pns.immediate_ack_pending,
            pns.ping_pending,
            challenge || prev_challenge,
            response,
        )
    }

    /// Increment the migration counter and return the new value
    pub(crate) fn new_migration(&mut self) -> u64 {
        self.migration_counter = self.migration_counter.wrapping_add(1);
        self.migration_counter
    }

    /// Returns the stateless reset token for this path, if any.
    pub(crate) fn token(&self) -> Option<ResetToken> {
        self.stateless_reset_token
    }

    /// Sets the stateless reset token for this path, replacing any previously stored token.
    pub(crate) fn new_token(&mut self, token: ResetToken) {
        self.stateless_reset_token = Some(token);
    }

    /// Per-path metrics snapshot for the multipath scheduler. `None` for a pending (not yet
    /// active) path.
    pub(crate) fn metrics(&self, side: Side) -> Option<PathMetrics> {
        let d = self.data.active()?;
        let cwnd = d.congestion.window();
        let in_flight = d.in_flight.bytes;
        let mtu = d.current_mtu() as u64;
        Some(PathMetrics {
            cwnd,
            in_flight,
            mtu,
            smoothed_rtt: d.rtt.get(),
            min_rtt: d.rtt.min(),
            is_ready: !d.congested && cwnd > in_flight + mtu,
            is_backup: matches!(d.path_status.effective_status(side), PathStatusType::Backup),
        })
    }

    /// Current path MTU, if this path is active.
    pub(crate) fn current_mtu(&self) -> Option<u16> {
        self.data.active().map(|d| d.current_mtu())
    }

    /// The active remote connection ID to address packets on this path, if any.
    pub(crate) fn active_rem_cid(&self) -> Option<ConnectionId> {
        self.rem_cid.active()
    }

    /// Length of the connection IDs this side issues on this path — the destination CID length of
    /// inbound packets, needed to parse their short header.
    pub(crate) fn local_cid_len(&self) -> usize {
        self.local_cid.cid_len()
    }

    /// Largest Data-space packet number received on this path, the base for truncated-PN expansion
    /// of the next inbound packet.
    pub(crate) fn data_largest_received(&self) -> u64 {
        self.pns(Epoch::Data).rx_packet
    }

    /// Bytes currently in flight (sent, not yet acked or declared lost) on this path. Zero if the
    /// path is not active.
    pub(crate) fn in_flight_bytes(&self) -> u64 {
        self.data.active().map_or(0, |d| d.in_flight.bytes)
    }

    /// Allocate the next Data-space packet number for this path, returning it together with the
    /// largest packet number the peer has acknowledged (for truncated PN encoding).
    pub(crate) fn alloc_data_pn(&mut self, rng: &mut (impl Rng + ?Sized)) -> (u64, u64) {
        let pns = self.pns_mut(Epoch::Data);
        let number = pns.allocate(rng);
        let largest_acked = pns.largest_acked_packet.unwrap_or(0);
        (number, largest_acked)
    }

    /// Clear a pending PING request on this path's Data space (it has just been written).
    pub(crate) fn clear_ping(&mut self) {
        self.pns_mut(Epoch::Data).ping_pending = false;
    }

    /// Write a Data-space ACK for this path into `buf` if one is pending, returning the largest
    /// acknowledged packet number (recorded on the sent packet for ack-of-ack handling). ACKs are
    /// non-ack-eliciting and path-scoped (tagged with `path_id` when multipath is enabled).
    pub(crate) fn write_ack(
        &mut self,
        now: Instant,
        multipath: bool,
        path_id: PathId,
        buf: &mut crate::conn::TransmitBuf,
    ) -> Option<u64> {
        use crate::coding::Encodable;
        let receiving_ecn = self.receiving_ecn;
        let pns = self.pns(Epoch::Data);
        if !pns.pending_acks.can_send() {
            return None;
        }
        let ranges = pns.pending_acks.ranges();
        if ranges.is_empty() {
            return None;
        }
        let largest = ranges.max();
        let ecn = receiving_ecn.then_some(&pns.ecn_counters);
        let delay_micros = pns.pending_acks.ack_delay(now).as_micros() as u64;
        let ack_delay_exp = crate::transport_parameters::TransportParameters::default()
            .ack_delay_exponent
            .into_inner();
        let delay = delay_micros >> ack_delay_exp;
        let ack = crate::frame::Ack::encoder(multipath.then_some(path_id), delay as _, ranges, ecn);
        ack.encode(buf);
        self.pns_mut(Epoch::Data).pending_acks.acks_sent();
        largest
    }

    /// Write PATH_RESPONSE / PATH_CHALLENGE for this path into `buf`. Returns
    /// `(wrote_ack_eliciting, needs_min_mtu_padding)` — both validation frames require the datagram
    /// to be padded to the minimum initial size (RFC 9000 anti-amplification).
    pub(crate) fn write_path_validation(
        &mut self,
        buf: &mut crate::conn::TransmitBuf,
    ) -> (bool, bool) {
        use crate::coding::Encodable;
        let Some(d) = self.data.active_mut() else {
            return (false, false);
        };
        let (mut ack_eliciting, mut pad) = (false, false);
        let remote = d.addresses.remote;
        if let Some(token) = d.path_responses.pop_on_path(remote) {
            crate::frame::PathResponse(token).encode(buf);
            ack_eliciting = true;
            pad = true;
        }
        // Transmit our challenge on every outgoing packet while the path is unvalidated.
        if let Some(token) = d.challenge {
            d.challenge_pending = false;
            crate::frame::PathChallenge(token).encode(buf);
            ack_eliciting = true;
            pad = true;
        }
        (ack_eliciting, pad)
    }

    /// Addressing for a datagram sent on this path: `(source, destination, dscp, ecn)`.
    /// `None` if the path is not active.
    pub(crate) fn send_addressing(
        &self,
        conn_dscp: Option<u8>,
    ) -> Option<(SocketAddr, SocketAddr, Option<u8>, Option<crate::shared::EcnCodepoint>)> {
        let d = self.data.active()?;
        Some((
            d.addresses.local,
            d.addresses.remote,
            d.dscp.or(conn_dscp),
            d.sending_ecn.then_some(crate::shared::EcnCodepoint::Ect0),
        ))
    }

    /// Record a packet just sent on this path's Data space: update stats and anti-amplification,
    /// register the [`SentPacket`] for loss recovery, and feed the congestion controller.
    pub(crate) fn record_sent(
        &mut self,
        now: Instant,
        pn: u64,
        size: u16,
        ack_eliciting: bool,
        largest_acked: Option<u64>,
    ) {
        self.stats.sent_packets += 1;
        self.stats.sent_bytes += size as u64;
        let (data, pns) = self.data_and_pns_mut(Epoch::Data);
        let Some(data) = data else { return };
        data.total_sent = data.total_sent.saturating_add(size as u64);
        let in_flight = data.in_flight.bytes;
        let generation = data.generation();
        let rate_sampler_state = data.rate_sampler.new_packet_state(now, in_flight, size as u64);
        let packet = SentPacket {
            path_generation: generation,
            largest_acked,
            time_sent: now,
            size,
            ack_eliciting,
            retransmits: crate::conn::spaces::ThinRetransmits::default(),
            stream_frames: crate::frame::StreamMetaVec::default(),
            rate_sampler_state,
        };
        data.sent(pn, packet, pns);
        if size != 0 {
            if ack_eliciting {
                pns.time_of_last_ack_eliciting_packet = Some(now);
            }
            data.congestion.on_transmit(size, &data.rate_sampler, pn);
        }
    }

    /// Record receipt of a decrypted packet on this path's Data PN space: dedup against replay,
    /// advance `rx_packet` (for truncated-PN expansion of later packets), and register the packet
    /// with `pending_acks` so a later send round emits an ACK for it. Returns `true` if the packet
    /// is a duplicate, in which case the caller must discard its frames. Mirrors the per-path half
    /// of the legacy `on_packet_authenticated` plus the `pending_acks.packet_received` finalization.
    pub(crate) fn record_received(&mut self, now: Instant, pn: u64, ack_eliciting: bool) -> bool {
        let pns = self.pns_mut(Epoch::Data);
        if pns.dedup.insert(pn) {
            return true;
        }
        pns.pending_acks.insert_one(pn, now);
        pns.pending_acks
            .packet_received(now, pn, ack_eliciting, &pns.dedup);
        if pn >= pns.rx_packet {
            pns.rx_packet = pn;
        }
        false
    }

    /// The Data-space reorder-loss deadline, if any (set by [`Self::detect_lost`]). When present it
    /// is the loss-detection timer's instant; selects loss-time mode over PTO mode.
    pub(crate) fn loss_time(&self) -> Option<Instant> {
        self.pns(Epoch::Data).loss_time
    }

    /// This path's PTO base (`rtt.get() + max(4*rttvar, granularity)`), if active.
    pub(crate) fn pto_base(&self) -> Option<Duration> {
        self.data.active().map(|d| d.rtt.pto_base())
    }

    /// Compute the next Data-space loss-detection timer instant, or `None` to stop the timer — the
    /// Data-epoch collapse of the legacy `set_loss_detection_timer`. Loss-time mode wins; otherwise
    /// PTO mode (`time_of_last_ack_eliciting + (pto_base + max_ack_delay) * 2^min(pto_count, 16)`),
    /// gated by: closed; anti-amplification blocked; or nothing ack-eliciting in flight and the peer
    /// has validated our address. `max_ack_delay` is the connection's `max_ack_delay_for_pto()`.
    pub(crate) fn arm_loss_detection(
        &self,
        max_ack_delay: Duration,
        peer_validated: bool,
        closed: bool,
    ) -> Option<Instant> {
        const MAX_BACKOFF_EXPONENT: u32 = 16;
        if closed {
            return None;
        }
        if let Some(loss_time) = self.pns(Epoch::Data).loss_time {
            return Some(loss_time);
        }
        let data = self.data.active()?;
        if data.anti_amplification_blocked(1) {
            return None;
        }
        if data.in_flight.ack_eliciting == 0 && peer_validated {
            return None;
        }
        let last = self.pns(Epoch::Data).time_of_last_ack_eliciting_packet?;
        let backoff = 2u32.pow(data.pto_count.min(MAX_BACKOFF_EXPONENT));
        Some(last + (data.rtt.pto_base() + max_ack_delay) * backoff)
    }

    /// PTO fired with no reorder loss: arm a tail-loss probe (1 if nothing ack-eliciting is in
    /// flight, else 2) and bump the PTO backoff. Probes surface via `send_obligations().loss_probe`.
    pub(crate) fn on_pto_fired(&mut self) {
        let count = if self.data.active().map_or(0, |d| d.in_flight.ack_eliciting) == 0 {
            1
        } else {
            2
        };
        let pns = self.pns_mut(Epoch::Data);
        pns.loss_probes = pns.loss_probes.saturating_add(count);
        if let Some(d) = self.data.active_mut() {
            d.pto_count = d.pto_count.saturating_add(1);
        }
    }

    /// Reset the PTO backoff after an ACK confirms forward progress (peer-validated).
    pub(crate) fn reset_pto_count(&mut self) {
        if let Some(d) = self.data.active_mut() {
            d.pto_count = 0;
        }
    }

    /// Consume one owed loss probe as a probe PING is written; returns whether one was owed (so the
    /// path stops force-emitting probes once the count reaches zero).
    pub(crate) fn take_loss_probe(&mut self) -> bool {
        let pns = self.pns_mut(Epoch::Data);
        if pns.loss_probes > 0 {
            pns.loss_probes -= 1;
            true
        } else {
            false
        }
    }
}

/// Per-path metrics snapshot consumed by the multipath scheduler.
pub(crate) struct PathMetrics {
    pub(crate) cwnd: u64,
    pub(crate) in_flight: u64,
    pub(crate) mtu: u64,
    pub(crate) smoothed_rtt: Duration,
    pub(crate) min_rtt: Duration,
    pub(crate) is_ready: bool,
    pub(crate) is_backup: bool,
}

/// Bookkeeping result of applying a received ACK to a path's Data PN space (slice 1), consumed by
/// the congestion/RTT (slice 2) and loss-detection (slice 3) steps.
// Used by the `conn` recv frame-processing slice (not yet wired); allow until then.
#[allow(dead_code, unreachable_pub)]
pub(crate) struct AckBookkeeping {
    /// Whether any previously-unacked packet was newly acknowledged.
    pub(crate) newly_acked: bool,
    /// Whether any newly-acked packet was ack-eliciting (gates RTT sampling).
    pub(crate) ack_eliciting_acked: bool,
    /// Whether this ACK advanced the largest acknowledged packet number.
    pub(crate) new_largest: bool,
    /// Send time of the largest acknowledged packet (for the RTT sample).
    pub(crate) largest_acked_packet_sent: Instant,
}

impl PathState {
    // Called by the `conn` recv frame-processing slice (not yet wired); allow until then.
    #[allow(dead_code)]
    /// Apply a received ACK to this path's Data PN space (slices 1–2): validate; update largest-acked;
    /// remove newly-acked packets (reducing in-flight, generation-guarded across active/prev); account
    /// the non-ack-eliciting tail; apply ack-of-ack; and feed per-path MTUD / delivery-rate / congestion
    /// (`on_ack_v2`, `on_end_acks_v2`) and the RTT estimator. `ack_delay` is the peer's decoded,
    /// clamped ACK delay (computed connection-side). Connection-level effects (stream-delivery
    /// confirmation, ack-frequency, black-hole timer) are applied by the caller. Loss detection is
    /// slice 3. Mirrors the per-path half of the legacy `on_ack_received` + `on_packet_acked`.
    pub(crate) fn on_ack(
        &mut self,
        now: Instant,
        ack: &crate::frame::Ack,
        ack_delay: Duration,
    ) -> Result<AckBookkeeping, crate::TransportError> {
        let pns = self.pns_mut(Epoch::Data);
        if ack.largest >= pns.next_packet_number {
            return Err(crate::TransportError::PROTOCOL_VIOLATION("unsent packet acked"));
        }
        let new_largest = if pns.largest_acked_packet.is_none_or(|pn| ack.largest > pn) {
            pns.largest_acked_packet = Some(ack.largest);
            if let Some(info) = pns.sent_packets.get(ack.largest) {
                pns.largest_acked_packet_sent = info.time_sent;
            }
            true
        } else {
            false
        };

        let mut newly_acked = crate::range_set::ArrayRangeSet::new();
        for range in ack.iter() {
            pns.check_ack(range.clone())?;
            for (pn, _) in pns.sent_packets.iter_range(range) {
                newly_acked.insert_one(pn);
            }
        }
        let largest_acked_packet_sent = pns.largest_acked_packet_sent;
        if newly_acked.is_empty() {
            return Ok(AckBookkeeping {
                newly_acked: false,
                ack_eliciting_acked: false,
                new_largest,
                largest_acked_packet_sent,
            });
        }

        // Take sent_packets out to break the borrow between the PN space and per-path congestion
        // state (the seam the legacy code also works around).
        let mut sent_packets = std::mem::take(&mut self.pns_mut(Epoch::Data).sent_packets);
        let mut ack_eliciting_acked = false;
        for packet in newly_acked.elts() {
            let Some(info) = sent_packets.remove(packet) else {
                continue;
            };
            {
                let pns = self.pns_mut(Epoch::Data);
                if !info.ack_eliciting && packet > pns.largest_ack_eliciting_sent {
                    pns.unacked_non_ack_eliciting_tail =
                        pns.unacked_non_ack_eliciting_tail.checked_sub(1).unwrap();
                }
            }
            if let Some(acked) = info.largest_acked {
                self.pns_mut(Epoch::Data).pending_acks.subtract_below(acked);
            }
            ack_eliciting_acked |= info.ack_eliciting;
            self.remove_in_flight(&info);

            // Slice 2: per-path congestion / MTUD / delivery-rate feedback for this acked packet.
            if let Some(data) = self.data.active_mut() {
                if data.mtud.on_acked(Epoch::Data, packet, info.size) {
                    let mtu = data.mtud.current_mtu();
                    data.congestion.on_mtu_update(mtu);
                }
                data.rate_sampler.update(now, packet, &info);
                // Ignore ACKs while the path is being validated (challenge outstanding), as the
                // legacy code does, so stale-path ACKs don't inflate the new path's window.
                if info.ack_eliciting && data.challenge.is_none() {
                    let app_limited = data.app_limited;
                    data.congestion.on_ack_v2(
                        now,
                        info.time_sent,
                        info.size.into(),
                        app_limited,
                        &data.rtt,
                        #[cfg(feature = "recv-ts")]
                        None,
                    );
                }
            }
            // TODO (recv merge): confirm delivery of info.stream_frames / reset_stream on the
            // connection-level StreamsState, and feed ack-frequency / black-hole timer.
        }
        self.pns_mut(Epoch::Data).sent_packets = sent_packets;

        // Slice 2 tail: end-of-acks congestion update + RTT sample.
        let next_pn = self.pns(Epoch::Data).next_packet_number;
        let largest_acked = self.pns(Epoch::Data).largest_acked_packet;
        let rtt_sample = crate::conn::instant_saturating_sub(now, largest_acked_packet_sent);
        if let Some(data) = self.data.active_mut() {
            data.rate_sampler.generate(&data.rtt);
            let app_limited = data.app_limited;
            let in_flight = data.in_flight.bytes;
            let rs = &mut data.rate_sampler;
            data.congestion.on_end_acks_v2(
                now,
                rtt_sample,
                ack_delay,
                app_limited,
                in_flight,
                largest_acked,
                rs,
            );
            if new_largest && ack_eliciting_acked {
                data.rtt.update(ack_delay, rtt_sample);
                if data.first_packet_after_rtt_sample.is_none() {
                    data.first_packet_after_rtt_sample = Some((Epoch::Data, next_pn));
                }
            }
        }

        Ok(AckBookkeeping {
            newly_acked: true,
            ack_eliciting_acked,
            new_largest,
            largest_acked_packet_sent,
        })
    }

    // Called by the `conn` recv frame-processing slice (not yet wired); allow until then.
    #[allow(dead_code)]
    /// Slice 3 (per-path half) of loss detection for this path's Data PN space: time/packet-threshold
    /// loss, persistent-congestion detection, per-path effects (rate-sampler, in-flight removal,
    /// MTUD, congestion `on_congestion_event_v2`), and `loss_time` for the next loss timer. Returns
    /// the lost frames (`retransmits` + `stream_frames`) for the connection to re-pool/re-queue
    /// (slice 3b). `congestion_period` is `pto * persistent_congestion_threshold` (computed
    /// connection-side, since PTO depends on the connection ack delay). Mirrors the per-path half of
    /// the legacy `detect_lost_packets` + `handle_lost_packets`.
    pub(crate) fn detect_lost(
        &mut self,
        now: Instant,
        time_threshold: f32,
        packet_threshold: u64,
        congestion_period: Duration,
        due_to_ack: bool,
    ) -> LostFrames {
        let mut out = LostFrames::default();
        let Some((in_flight_mtu_probe, rtt, first_after)) = self.data.active().map(|d| {
            (
                d.mtud.in_flight_mtu_probe(),
                d.rtt.conservative(),
                d.first_packet_after_rtt_sample,
            )
        }) else {
            return out;
        };
        let loss_delay = std::cmp::max(rtt.mul_f32(time_threshold), TIMER_GRANULARITY);
        let Some(lost_send_time) = now.checked_sub(loss_delay) else {
            return out;
        };

        let pns = self.pns_mut(Epoch::Data);
        pns.loss_time = None;
        let Some(largest_acked) = pns.largest_acked_packet else {
            return out;
        };

        let mut lost_packets = Vec::<u64>::new();
        let mut lost_mtu_probe = None;
        let mut size_of_lost = 0u64;
        let mut persistent_start: Option<Instant> = None;
        let mut prev_packet = None;
        let mut in_persistent_congestion = false;

        for (packet, info) in pns.sent_packets.iter_range(0..largest_acked) {
            if prev_packet != Some(packet.wrapping_sub(1)) {
                persistent_start = None;
            }
            if info.time_sent <= lost_send_time || largest_acked >= packet + packet_threshold {
                if Some(packet) == in_flight_mtu_probe {
                    lost_mtu_probe = in_flight_mtu_probe;
                } else {
                    lost_packets.push(packet);
                    size_of_lost += info.size as u64;
                    if info.ack_eliciting && due_to_ack {
                        match persistent_start {
                            Some(start) if info.time_sent - start > congestion_period => {
                                in_persistent_congestion = true;
                            }
                            None if first_after.is_some_and(|x| x < (Epoch::Data, packet)) => {
                                persistent_start = Some(info.time_sent);
                            }
                            _ => {}
                        }
                    }
                }
            } else {
                let next_loss_time = info.time_sent + loss_delay;
                pns.loss_time = Some(
                    pns.loss_time
                        .map_or(next_loss_time, |x| std::cmp::min(x, next_loss_time)),
                );
                persistent_start = None;
            }
            prev_packet = Some(packet);
        }

        if lost_packets.is_empty() && lost_mtu_probe.is_none() {
            return out;
        }
        out.any_lost = !lost_packets.is_empty();
        let largest_lost_sent = lost_packets
            .last()
            .and_then(|&p| self.pns(Epoch::Data).sent_packets.get(p).map(|i| i.time_sent));
        let old_in_flight = self.data.active().map_or(0, |d| d.in_flight.bytes);

        for &packet in &lost_packets {
            let Some(info) = self.pns_mut(Epoch::Data).take(packet) else {
                continue;
            };
            if let Some(d) = self.data.active_mut() {
                d.rate_sampler.on_packet_lost(packet, &info);
            }
            self.remove_in_flight(&info);
            if let Some(d) = self.data.active_mut() {
                d.mtud.on_non_probe_lost(packet, info.size);
            }
            out.stream_frames.extend(info.stream_frames);
            out.retransmits.push(info.retransmits);
        }
        if let Some(probe) = lost_mtu_probe {
            // MTU probe loss must not trigger a congestion response; MTUD handles it on its own.
            let _ = self.pns_mut(Epoch::Data).take(probe);
        }

        if out.any_lost {
            let new_in_flight = self.data.active().map_or(0, |d| d.in_flight.bytes);
            let lost_ack_eliciting = old_in_flight != new_in_flight;
            if let Some(d) = self.data.active_mut() {
                let rtt_now = d.rtt.get();
                d.mtud.black_hole_detected(now, rtt_now);
                if lost_ack_eliciting {
                    if let Some(sent) = largest_lost_sent {
                        d.congested = true;
                        let rs = &mut d.rate_sampler;
                        d.congestion.on_congestion_event_v2(
                            now,
                            sent,
                            in_persistent_congestion,
                            size_of_lost,
                            rs,
                        );
                    }
                }
            }
        }
        out
    }
}

/// Frames recovered from packets declared lost on a path (slice 3a), to be re-queued/re-pooled on
/// the connection-level stream state and any-path retransmit pool by the caller (slice 3b).
// Used by the `conn` recv frame-processing slice (not yet wired); allow until then.
#[allow(dead_code, unreachable_pub)]
#[derive(Default)]
pub(crate) struct LostFrames {
    pub(crate) retransmits: Vec<crate::conn::spaces::ThinRetransmits>,
    pub(crate) stream_frames: Vec<crate::frame::StreamMeta>,
    pub(crate) any_lost: bool,
}

#[cfg(test)]
impl PathState {
    /// A minimal active, Data-space path for exercising the per-path send/recv/ACK machinery in
    /// isolation across modules (no crypto — `record_sent`/`record_received`/`on_ack` operate purely
    /// on PN-space + congestion state). Deterministic PN allocation (no skip filter), so packet
    /// numbers are sequential. Local `127.0.0.1:1`, remote `127.0.0.1:2`, remote CID `1..=8`.
    pub(crate) fn active_test_path() -> Self {
        Self::active_test_path_for(PathId::INITIAL)
    }

    /// Like [`Self::active_test_path`] but for an arbitrary `PathId`, with addresses derived from it
    /// (`127.0.0.1:{2*id+1}` local, `:{2*id+2}` remote) so distinct paths are distinguishable.
    pub(crate) fn active_test_path_for(id: PathId) -> Self {
        let now = Instant::now();
        let config = crate::config::TransportConfig::default();
        let base = id.0 as u16 * 2;
        let addresses = crate::FourTuple {
            remote: format!("127.0.0.1:{}", base + 2).parse().unwrap(),
            local: format!("127.0.0.1:{}", base + 1).parse().unwrap(),
        };
        let mut data = PathData::new(
            addresses,
            false,
            None,
            0,
            now,
            config.path_config.clone(),
            id,
        );
        // An established path is address-validated, so it isn't anti-amplification limited (which
        // would otherwise suppress the loss-detection timer in the test fixture).
        data.validated = true;
        let space = PathSpace::new_deterministic(now, Epoch::Data);
        let local_cid = CidState::new(8, None, now, 1);
        let rem_cid = CidQueue::new(ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]));
        PathState::new(local_cid, rem_cid, space, Some(data))
    }

    /// Request a PING on this path's Data space, so the next send round emits an ack-eliciting
    /// packet on it even with no other data pending.
    pub(crate) fn request_ping(&mut self) {
        self.pns_mut(Epoch::Data).ping_pending = true;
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
pub(crate) struct HandshakeSpace {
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
pub(crate) enum PathSpace {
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
    pub(crate) fn new(now: Instant, epoch: Epoch, rng: &mut (impl Rng + ?Sized)) -> Self {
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
    pub(crate) fn new_deterministic(now: Instant, epoch: Epoch) -> Self {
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
    /// Whether we're certain the peer can both send and receive on this address
    ///
    /// Initially equal to `use_stateless_retry` for servers, and becomes false again on every
    /// migration. Always true for clients.
    pub(crate) validated: bool,
    /// Total size of all UDP datagrams sent on this path
    pub(crate) total_sent: u64,
    /// Total size of all UDP datagrams received on this path
    pub(crate) total_recvd: u64,
    /// The state of the MTU discovery process
    pub(crate) mtud: MtuDiscovery,
    /// Packet number of the first packet sent after an RTT sample was collected on this path
    ///
    /// Used in persistent congestion determination.
    pub(crate) first_packet_after_rtt_sample: Option<(Epoch, u64)>,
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
    pub(crate) rate_sampler: delivery_rate::RateSampler,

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
        !self.validated && self.total_recvd * 3 < self.total_sent + bytes_to_send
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
}

pub(crate) enum PathMap<T> {
    Single(T),
    Multi { inner: Vec<Option<T>>, len: usize },
}

impl<T: Default> Default for PathMap<T> {
    fn default() -> Self {
        Self::Single(T::default())
    }
}

impl<T> PathMap<T> {
    pub(crate) fn new(max_path_id: PathId) -> Self {
        Self::Multi {
            inner: Vec::with_capacity(max_path_id.0 as usize + 1),
            len: 0,
        }
    }

    /// Consume this map, transforming each value with its `PathId` and preserving the Single/Multi
    /// shape. Used by the established handoff to wrap each `PathState` into a `PathConn`.
    pub(crate) fn map<U>(self, mut f: impl FnMut(PathId, T) -> U) -> PathMap<U> {
        match self {
            Self::Single(value) => PathMap::Single(f(PathId::INITIAL, value)),
            Self::Multi { inner, len } => PathMap::Multi {
                inner: inner
                    .into_iter()
                    .enumerate()
                    .map(|(i, slot)| slot.map(|value| f(PathId(i as u32), value)))
                    .collect(),
                len,
            },
        }
    }

    pub(crate) fn get(&self, id: PathId) -> Option<&T> {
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

    pub(crate) fn get_mut(&mut self, id: PathId) -> Option<&mut T> {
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

    pub(crate) fn reserve(&mut self, max_path_id: PathId) {
        if let Self::Multi { inner, .. } = self {
            inner.reserve_exact(max_path_id.0 as usize + 1 - inner.len());
        }
    }

    pub(crate) fn insert(&mut self, id: PathId, value: T) {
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

    pub(crate) fn remove(&mut self, id: PathId) -> Option<T> {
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

    pub(crate) fn contains_key(&self, id: PathId) -> bool {
        self.get(id).is_some()
    }

    pub(crate) fn keys(&self) -> impl Iterator<Item = PathId> + '_ {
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

    pub(crate) fn iter(&self) -> impl Iterator<Item = (PathId, &T)> {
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

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (PathId, &mut T)> {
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

    pub(crate) fn values(&self) -> impl Iterator<Item = &T> {
        match self {
            Self::Single(t) => Either::Left(once(t)),
            Self::Multi { inner, .. } => Either::Right(inner.iter().filter_map(|v| v.as_ref())),
        }
    }

    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        match self {
            Self::Single(t) => Either::Left(once(t)),
            Self::Multi { inner, .. } => Either::Right(inner.iter_mut().filter_map(|v| v.as_mut())),
        }
    }

    pub(crate) fn first(&self) -> Option<(PathId, &T)> {
        self.iter().next()
    }

    pub(crate) fn promote(&mut self, max_path_id: PathId) {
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
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multi { len, .. } => *len,
        }
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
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

#[cfg(test)]
mod ack_slice_tests {
    use super::*;
    use crate::frame::Ack;
    use crate::range_set::ArrayRangeSet;
    use rand::SeedableRng;

    use super::PathState;

    // Runtime-verifies ACK slices 1–2: sending a packet raises in-flight; acking it frees in-flight
    // (generation-guarded removal) and the bookkeeping reports the ack-eliciting acknowledgement.
    #[test]
    fn record_sent_then_ack_frees_in_flight() {
        let mut path = PathState::active_test_path();
        let mut rng = rand::rngs::StdRng::from_seed([7u8; 32]);
        let now = Instant::now();

        let (pn, _) = path.alloc_data_pn(&mut rng);
        path.record_sent(now, pn, 1200, true, None);
        assert_eq!(
            path.data.active().unwrap().in_flight.bytes,
            1200,
            "in-flight should reflect the sent packet"
        );

        let mut ranges = ArrayRangeSet::new();
        ranges.insert_one(pn);
        let ack = Ack {
            path_id: None,
            largest: pn,
            delay: 0,
            ranges,
            ecn: None,
        };
        let later = now + Duration::from_millis(10);
        let bk = path.on_ack(later, &ack, Duration::ZERO).unwrap();

        assert!(bk.newly_acked, "the packet should be newly acknowledged");
        assert!(bk.ack_eliciting_acked, "the acked packet was ack-eliciting");
        assert_eq!(
            path.data.active().unwrap().in_flight.bytes,
            0,
            "in-flight should be freed after the ack"
        );
    }
}
