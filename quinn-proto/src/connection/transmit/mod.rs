//! Transmission logic for QUIC connections
//!
//! This module provides a state machine-based approach to packet transmission,
//! separating handshake and established connection phases for optimal performance.
//!
//! ## Architecture
//!
//! The transmission logic is organized by connection phase:
//! - **Handshake**: Uses space loop with coalescing (Initial, Handshake, Data)
//! - **Established**: Optimized 1-RTT only path (Phase 3)
//! - **Closing**: CONNECTION_CLOSE in appropriate spaces

use std::{
    mem,
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use bytes::Bytes;
use tinyvec::TinyVec;
use tracing::{debug, trace};

use super::{
    Connection, ConnectionSide, Event, MIN_PACKET_SPACE, PathsView, Retransmits, SendableFrames,
    StateType, StreamsState, ThinRetransmits, TransportParameters,
    paths::{PathError, PathEvent, PathId, PathMap, PathState, PathStatusType},
    spaces::SpaceId,
    timer::{BaseTimer, ConnTimer},
};
use crate::{
    FrameStats, MIN_INITIAL_SIZE, Transmit, TransportErrorCode, VarInt,
    frame::{
        self, Ack, ConnectionClose, Crypto, FrameStruct, MaybeFrame, PathStatus, StreamMetaVec,
    },
    packet::{EncryptionLevel, Space},
    scheduler::ScheduleDecision,
    shared::{ConnectionId, EcnCodepoint},
    token::{Token, TokenPayload},
};

mod buffer;
pub(super) use buffer::TransmitBuf;

mod builder;
pub(super) use builder::PacketBuilder;
use builder::{DatagramBuilder, DatagramKind, PadDatagram};

/// Iterator that yields [`Transmit`]s lazily for multiple paths
///
/// This enables multipath transmission by yielding packets for different paths
/// as congestion windows allow. The iterator dispatches to phase-specific
/// transmitters based on the connection state.
pub struct Transmitter<'a> {
    conn: &'a mut Connection,
    now: Instant,
    /// Maximum datagrams to produce in this iteration
    max_datagrams: NonZeroUsize,
    /// Current transmission phase
    phase: TransmitPhase,
    /// Whether we've completed iteration
    done: bool,
}

impl<'a> Transmitter<'a> {
    pub(super) fn new(conn: &'a mut Connection, now: Instant, max_datagrams: NonZeroUsize) -> Self {
        let max_datagrams = match conn.config.enable_segmentation_offload {
            false => NonZeroUsize::MIN,
            true => max_datagrams,
        };

        // Phase is stable during transmission: state changes only occur in handle_event/handle_timeout
        let phase = conn.transmit_phase();
        Self {
            conn,
            now,
            max_datagrams,
            phase,
            done: false,
        }
    }

    /// Produces the next `Transmit` if available
    #[hotpath::measure]
    pub fn poll_transmit(&mut self, buf: &mut Vec<u8>) -> Option<Transmit> {
        if self.done {
            return None;
        }

        let result = match self.phase {
            TransmitPhase::Handshake => self.poll_handshake(buf),
            TransmitPhase::Established => self.poll_established(buf),
            TransmitPhase::Closing => self.poll_closing(buf),
        };

        if result.is_none() {
            self.done = true;
        }

        result
    }

    #[hotpath::measure]
    fn priority_path(&self, excluded: &[PathId]) -> Option<PathId> {
        if !self.conn.multipath_enabled() {
            return Some(PathId::INITIAL).filter(|id| !excluded.contains(id));
        }
        for (path_id, path) in self.conn.usable_paths() {
            if excluded.contains(&path_id)
                || self.conn.abandoned_paths.contains(&path_id)
                || Some(path_id) > self.conn.negotiated_max_path_id()
            {
                continue;
            }

            if path.challenge_pending || !path.path_responses.is_empty() {
                return Some(path_id);
            }
            // Prioritize paths needing ACKs, pings, or loss probes.
            // Loss probes are critical: when PTO fires for a path, we must transmit on that path something ack-eliciting.
            // If the scheduler always favors other paths, lost data is never detected and retransmitted,
            // causing flow control deadlock (e.g. STREAM stays out-of-order and flow control stalls)
            // as the peer will never sends an ACK on that path that reveals the loss.
            if let Some(path) = self.conn.paths.get(path_id) {
                if path.pns.pending() {
                    return Some(path_id);
                }
            }
        }
        None
    }

    /// Select a path for the next batch via policy pre-filter plus the configured scheduler
    #[hotpath::measure]
    fn schedule_path(&mut self, excluded: &[PathId]) -> ScheduleDecision {
        // Paths with pending challenges, responses, ACKs, or loss probes bypass
        // the scheduler.
        if let Some(priority_path) = self.priority_path(excluded) {
            return ScheduleDecision::Use(priority_path);
        }

        let side = self.conn.side();
        let control_frames = !self.conn.spaces[Space::Data]
            .pending
            .is_empty(&self.conn.streams);

        // Policy pre-filter:
        //  - validated
        //  - not abandoned
        //  - preferred status tier (AVAILABLE over any BACKUP)
        //  - with something to send.
        // Admission (cwnd, pacing) is the scheduler's job
        let mut has_available = false;
        let mut candidates: TinyVec<[PathId; 4]> = TinyVec::new();
        for (path_id, path) in self.conn.usable_paths() {
            if excluded.contains(&path_id)
                || self.conn.abandoned_paths.contains(&path_id)
                || !path.is_validated()
            {
                continue;
            }
            let is_available = !path.is_backup(side);
            if has_available && !is_available {
                continue;
            }
            if !control_frames
                && !self
                    .conn
                    .streams
                    .can_send_stream_data(&self.conn.steering, path_id)
                && !self
                    .conn
                    .datagrams
                    .has_pending(&self.conn.steering, path_id)
            {
                // Without control frames to carry, only paths with payload matter
                continue;
            }
            if is_available && !has_available {
                has_available = true;
                candidates.clear();
            }
            candidates.push(path_id);
        }

        if self.conn.packet_scheduler.is_none() || candidates.is_empty() {
            // Preserved fallback: gives MTU probes and edge cases a path to try
            return match self
                .conn
                .paths
                .first()
                .map(|(id, _)| id)
                .filter(|id| !excluded.contains(id))
            {
                Some(id) => ScheduleDecision::Use(id),
                None => ScheduleDecision::Blocked,
            };
        }

        let view = PathsView::new(
            &candidates,
            &self.conn.paths,
            &self.conn.streams,
            &self.conn.datagrams,
            &self.conn.steering,
            side,
            self.max_datagrams.get(),
        );
        let scheduler = self.conn.packet_scheduler.as_mut().expect("checked above");
        match scheduler.schedule(&view, self.now) {
            ScheduleDecision::NoPath => view.defer_hint(self.now),
            // If the scheduler returns a wrong path id
            ScheduleDecision::Use(id) if !candidates.contains(&id) => {
                debug_assert!(false, "scheduler returned non-candidate path");
                trace!(%id, "scheduler returned non-candidate path, ending poll");
                ScheduleDecision::Blocked
            }
            decision => decision,
        }
    }

    #[hotpath::measure]
    fn poll_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Transmit> {
        // Only the initial path is used during handshake phase
        let path_id = PathId::INITIAL;
        let mut space = Space::Initial;

        let mut builder = DatagramBuilder::new(
            buf,
            true,
            self.max_datagrams,
            self.conn.path_data(path_id).current_mtu().into(),
        );

        self.check_ack_frequency();

        let rem_cid = self.active_remote_cid(path_id)?;

        loop {
            let max_packet_size = match builder.max_packet_size() {
                Some(size) => size,
                None => break,
            };

            let space_id = SpaceId::new(space, path_id);
            let can_send = self.space_can_send(space_id, max_packet_size, false);
            let path_should_send = {
                let needs_loss_probe = self
                    .conn
                    .pns(space_id)
                    .is_some_and(|pns| pns.loss_probes > 0);
                !can_send.is_empty() || self.conn.crypto.has_keys(space.into()) && needs_loss_probe
            };

            if !path_should_send {
                match space.next() {
                    Some(next_space) => {
                        space = next_space;
                        continue;
                    }
                    None => break,
                }
            }

            let send_blocked = if path_should_send && !builder.has_space() {
                self.path_congestion_check(space_id, &builder.buf, &can_send, self.now)
            } else {
                PathBlocked::No
            };

            match send_blocked {
                PathBlocked::No => {}
                PathBlocked::Unknown => break,
                _ => {
                    builder.congestion_blocked = true;
                    match space.next() {
                        Some(next_space) => {
                            space = next_space;
                            continue;
                        }
                        None => break,
                    }
                }
            }

            if !builder.has_space() {
                if self.start_new_datagram(space_id, &mut builder) {
                    break;
                }
                builder.coalesce_allowed = true;
            }

            builder.debug_assert_coalesce_space();

            //
            // From here on, we've determined that a packet will definitely be sent.
            //

            if self.conn.crypto.has_keys(EncryptionLevel::Initial)
                && space == Space::Handshake
                && self.conn.side.is_client()
            {
                // A client stops both sending and processing Initial packets when it
                // sends its first Handshake packet.
                self.conn.discard_space(self.now, Space::Initial);
            }

            builder.space_pad(space_id, can_send.other, self.conn);

            let mut packet_builder = PacketBuilder::new(
                self.now,
                space_id,
                rem_cid,
                &mut builder.buf,
                can_send.other,
                self.conn,
            )?;
            builder.coalesce_allowed &= !packet_builder.short_header;
            builder.last_packet_number = Some(packet_builder.exact_number);

            self.fill_packet(space_id, false, &mut packet_builder, can_send);
            if packet_builder.sent_frames().requires_padding {
                builder.pad |= PadDatagram::ToMinMtu;
            }
            builder.only_acks &= packet_builder.sent_frames().is_ack_only(&self.conn.streams);

            // Now we need to finish the packet. Before we do so we need to know if we will
            // be coalescing the next packet into this one, or will be ending the datagram
            // as well. Because if this is the last packet in the datagram more padding
            // might be needed because of the packet type, or to fill the GSO segment size.

            // Are we allowed to coalesce AND is there enough space for another packet in
            // this datagram AND is there another packet to send in this or the next space?
            let coalesce = builder.coalesce_allowed
                && packet_builder.coalesce_headroom() > MIN_PACKET_SPACE
                && self.has_pending_packet(space, packet_builder.segment_size());
            match self.finish_packet(coalesce, &mut builder.pad, packet_builder) {
                PacketResult::Done => {}
                PacketResult::Clip => builder.clip_segment_size(),
                PacketResult::GsoInterrupt => break,
            }
        }

        self.finalize_transmit(path_id, &builder);

        // We should be in the established state only briefly (and only on the client side),
        // so we do not handle MTU probe here.
        if builder.is_empty() {
            return None;
        }

        self.conn
            .stats
            .udp_tx
            .on_sent(builder.num_datagrams() as u64, builder.len());
        let dscp = self.conn.dscp;
        let path_data = self.conn.path_data_mut(path_id);
        let destination = path_data.addresses.remote;
        trace!(
            segment_size = builder.segment_size(),
            last_datagram_len = builder.len() % builder.segment_size(),
            ?destination,
            "sending {} bytes in {} datagrams during handshake phase",
            builder.len(),
            builder.num_datagrams()
        );
        path_data.total_sent = path_data.total_sent.saturating_add(builder.len() as u64);

        Some(Transmit {
            source: path_data.addresses.local,
            destination,
            dscp: path_data.dscp.or(dscp),
            ecn: path_data.sending_ecn.then_some(EcnCodepoint::Ect0),
            size: builder.len(),
            segment_size: match builder.num_datagrams() {
                1 => None,
                _ => Some(builder.segment_size()),
            },
            path_id,
        })
    }

    #[hotpath::measure]
    fn poll_established(&mut self, buf: &mut Vec<u8>) -> Option<Transmit> {
        debug_assert!(
            self.conn.state.is_established(),
            "discrepancy between transmit phase and connection state",
        );

        // Invariant across retries within this poll: path statuses do not change
        // while we build a single datagram.
        let has_available_path = self
            .conn
            .usable_paths()
            .any(|(_, d)| !d.is_backup(self.conn.side()));

        self.conn.timers.stop(ConnTimer::Scheduler);

        let mut excluded: Vec<PathId> = Vec::new();
        loop {
            let path_id = match self.schedule_path(&excluded) {
                ScheduleDecision::Use(id) => id,
                ScheduleDecision::Defer(wake) => {
                    self.conn.timers.set(ConnTimer::Scheduler, wake);
                    return None;
                }
                ScheduleDecision::Blocked => return None,
                ScheduleDecision::NoPath => {
                    debug_assert!(false, "schedule_path left NoPath unresolved");
                    return None;
                }
            };

            // A scheduler must never return an excluded path
            if excluded.contains(&path_id) {
                debug_assert!(false, "scheduler returned excluded path");
                trace!(%path_id, "scheduler returned excluded path, ending poll");
                return None;
            }

            debug_assert!(
                buf.is_empty(),
                "transmit buffer not empty at start of attempt"
            );
            buf.clear();
            match self.attempt_transmit(buf, path_id, has_available_path) {
                Some(transmit) => {
                    if let Some(scheduler) = self.conn.packet_scheduler.as_mut() {
                        scheduler.on_sent(path_id, transmit.size, self.now);
                    }
                    return Some(transmit);
                }
                None => {
                    // Nothing fit on this path (no CID, congestion surprise, or
                    // empty fill).
                    excluded.push(path_id);
                }
            }
        }
    }

    #[hotpath::measure]
    fn attempt_transmit(
        &mut self,
        buf: &mut Vec<u8>,
        path_id: PathId,
        has_available_path: bool,
    ) -> Option<Transmit> {
        let space = Space::Data;
        debug_assert!(
            self.conn.crypto.has_keys(EncryptionLevel::OneRtt),
            "established transmit without 1-RTT keys"
        );

        let mut builder = DatagramBuilder::new(
            buf,
            false,
            self.max_datagrams,
            self.conn
                .paths
                .get(path_id)?
                .data
                .active()?
                .current_mtu()
                .into(),
        );

        if let Some(challenge) = self.send_prev_path_challenge(self.now, &mut builder, path_id) {
            return Some(challenge);
        }

        self.check_ack_frequency();

        // Check if there is at least one active CID to use for sending
        // TODO(@bastienvty): if fails, try another path
        let rem_cid = self.active_remote_cid(path_id)?;
        let space_id = SpaceId::Data(path_id);

        // Is the path backup when available paths exist?
        let is_backup = has_available_path
            && self
                .conn
                .path_data(path_id)
                .path_status
                .effective_status(self.conn.side())
                == PathStatusType::Backup;

        loop {
            let max_packet_size = match builder.max_packet_size() {
                Some(size) => size,
                None => break,
            };

            let can_send = self.space_can_send(space_id, max_packet_size, is_backup);
            let path_should_send = {
                let path_should_send = if is_backup {
                    // ACKs are path-exclusive and need to be send regardless of their status
                    can_send.path_exclusive || can_send.acks
                } else {
                    !can_send.is_empty()
                };
                // 1-RTT keys are guaranteed if we are here
                path_should_send || self.conn.paths.get(path_id)?.pns.loss_probes > 0
            };

            let send_blocked = if path_should_send {
                self.path_congestion_check(space_id, &builder.buf, &can_send, self.now)
            } else {
                PathBlocked::No
            };

            match send_blocked {
                PathBlocked::No => {}
                PathBlocked::Unknown => break,
                _ => {
                    trace!(?space, %path_id, ?send_blocked, "congestion blocked");
                    builder.congestion_blocked = true;
                }
            }

            if !path_should_send || send_blocked != PathBlocked::No {
                // Blocked path must not starve the peer's ACK clock: ACKs are not
                // congestion-controlled, send one standalone ACK-only datagram
                if matches!(
                    send_blocked,
                    PathBlocked::CongestionWindow | PathBlocked::Pacing
                ) && builder.is_empty()
                    && can_send.acks
                    && !self.start_new_datagram(space_id, &mut builder)
                {
                    if let Some(mut packet_builder) = PacketBuilder::new(
                        self.now,
                        space_id,
                        rem_cid,
                        &mut builder.buf,
                        false,
                        self.conn,
                    ) {
                        builder.last_packet_number = Some(packet_builder.exact_number);
                        let mut stats = self
                            .conn
                            .paths
                            .get_mut(path_id)
                            .expect("path checked above")
                            .stats
                            .frame_tx;
                        self.populate_acks(self.now, space_id, &mut packet_builder, &mut stats);
                        let path = self
                            .conn
                            .paths
                            .get_mut(path_id)
                            .expect("path checked above");
                        path.stats.frame_tx = stats;
                        if packet_builder.sent_frames().largest_acked.is_some() {
                            path.pns.pending_acks.acks_sent();
                            self.conn.timers.stop((path_id, BaseTimer::MaxAckDelay));
                        }
                        trace!(?space, %path_id, "sent ACK-only datagram while blocked");
                        let _ = self.finish_packet(false, &mut builder.pad, packet_builder);
                    }
                }
                // Nothing (more) to do on this path
                if self.conn.crypto.has_keys(space.into()) {
                    trace!(?space, %path_id, "nothing to send");
                }
                break;
            }

            if self.start_new_datagram(space_id, &mut builder) {
                break;
            }

            //
            // From here on, we've determined that a packet will definitely be sent.
            //

            if let Some(ref mut prev) = self.conn.crypto.prev_crypto {
                prev.update_unacked = false;
            }

            builder.space_pad(space_id, can_send.other, self.conn);

            let mut packet_builder = PacketBuilder::new(
                self.now,
                space_id,
                rem_cid,
                &mut builder.buf,
                can_send.other,
                self.conn,
            )?;
            builder.last_packet_number = Some(packet_builder.exact_number);

            // Send an off-path PATH_RESPONSE. Prioritized over on-path data to ensure that
            // path validation can occur while the link is saturated.
            if packet_builder.first_datagram() {
                let path = self.conn.paths.get_mut(path_id)?;
                let path_data = path.data.active_mut()?;
                if let Some((token, remote)) = path_data
                    .path_responses
                    .pop_off_path(path_data.addresses.remote)
                {
                    let local = path_data.addresses.local;
                    let dscp = path_data.dscp;
                    packet_builder.write_frame_with_log_msg(
                        frame::PathResponse(token),
                        &mut path.stats.frame_tx,
                        Some("(off-path)"),
                    );
                    packet_builder.pad_to(MIN_INITIAL_SIZE);
                    packet_builder.finish_and_track(self.now, self.conn, PadDatagram::ToMinMtu);
                    let total_len = builder.len();
                    self.conn.stats.udp_tx.on_sent(1, total_len);

                    return Some(Transmit {
                        source: local,
                        destination: remote,
                        dscp: dscp.or(self.conn.dscp),
                        ecn: None,
                        size: total_len,
                        segment_size: None,
                        path_id,
                    });
                }
            }

            self.fill_packet(space_id, is_backup, &mut packet_builder, can_send);
            if packet_builder.sent_frames().requires_padding {
                builder.pad |= PadDatagram::ToMinMtu;
            }
            builder.only_acks &= packet_builder.sent_frames().is_ack_only(&self.conn.streams);

            // We cannot coalesce 1-RTT packets together, we can however fill a packet with frames
            // up to its maximum size. If we need a new datagram for the next packet, this means that
            // we need to finish the current packet with/without padding.
            match self.finish_packet(false, &mut builder.pad, packet_builder) {
                PacketResult::Done => {}
                PacketResult::Clip => builder.clip_segment_size(),
                PacketResult::GsoInterrupt => break,
            }
        }

        self.finalize_transmit(path_id, &builder);

        // Send MTU probe if necessary
        if builder.is_empty() {
            let pns = self.conn.pns_mut(space_id)?;
            std::mem::take(&mut pns.mtu_probe);
            let next_pn = pns.peek();
            let probe_size = self
                .conn
                .path_data_mut(path_id)
                .mtud
                .poll_transmit(self.now, next_pn)?;

            // We are definitely sending a DPLPMTUD probe.
            debug_assert_eq!(builder.num_datagrams(), 0);
            builder.start_new_datagram(DatagramKind::Probe(probe_size));

            let mut packet_builder = PacketBuilder::new(
                self.now,
                space_id,
                rem_cid,
                &mut builder.buf,
                true,
                self.conn,
            )?;
            builder.last_packet_number = Some(packet_builder.exact_number);

            // We implement MTU probes as ping packets padded up to the probe size
            trace!(?probe_size, "writing MTUD probe via PING");
            let supports_ack_frequency = self.conn.peer_supports_ack_frequency();
            let stats = &mut self.conn.paths.get_mut(path_id)?.stats.frame_tx;
            packet_builder.write_frame(frame::Ping, stats);

            // If supported by the peer, we want no delays to the probe's ACK
            if supports_ack_frequency {
                packet_builder.write_frame(frame::ImmediateAck, stats);
            }

            packet_builder.finish_and_track(self.now, self.conn, PadDatagram::ToSize(probe_size));

            self.conn.paths.get_mut(path_id)?.stats.sent_plpmtud_probes += 1;
        }

        self.conn
            .stats
            .udp_tx
            .on_sent(builder.num_datagrams() as u64, builder.len());
        let dscp = self.conn.dscp;
        let total_len = builder.len();

        let path_data = self.conn.path_data_mut(path_id);
        let destination = path_data.addresses.remote;
        trace!(
            segment_size = builder.segment_size(),
            last_datagram_len = builder.len() % builder.segment_size(),
            ?destination,
            "sending {} bytes in {} datagrams",
            total_len,
            builder.num_datagrams()
        );
        path_data.total_sent = path_data.total_sent.saturating_add(total_len as u64);

        Some(Transmit {
            source: path_data.addresses.local,
            destination,
            dscp: path_data.dscp.or(dscp),
            ecn: path_data.sending_ecn.then_some(EcnCodepoint::Ect0),
            size: total_len,
            segment_size: match builder.num_datagrams() {
                1 => None,
                _ => Some(builder.segment_size()),
            },
            path_id,
        })
    }

    #[hotpath::measure]
    fn poll_closing(&mut self, buf: &mut Vec<u8>) -> Option<Transmit> {
        let mark_app_limited = |paths: &mut PathMap<PathState>| {
            for path in paths.values_mut() {
                if let Some(data) = path.data.active_mut() {
                    data.app_limited = true;
                }
            }
        };
        match self.conn.state.as_type() {
            StateType::Drained => {
                mark_app_limited(&mut self.conn.paths);
                return None;
            }
            StateType::Draining | StateType::Closed => {
                // close is only reset once the associated packet had been
                // encoded successfully
                if !self.conn.close {
                    mark_app_limited(&mut self.conn.paths);
                    return None;
                }
            }
            // should never happen as we should be in a closing phase
            _ => unreachable!("tried to poll closing packets when the connection wasn't closing"),
        }

        // TODO(@bastienvty): send on the fastest path
        let path_id = self.conn.paths.first().map(|(id, _)| id)?;
        let rem_cid = self.active_remote_cid(path_id)?;

        let mut builder = DatagramBuilder::new(
            buf,
            true,
            self.max_datagrams,
            self.conn.path_data(path_id).current_mtu().into(),
        );

        // Only anti-amplification matters for close
        // TODO(@bastienvty): consider multiple paths if blocked on one
        if self.conn.side.is_server() && self.conn.path_data(path_id).anti_amplification_blocked(1)
        {
            return None;
        }

        builder.start_new_datagram(DatagramKind::Normal);

        // We coalesce every close packet but we do not handle more than one UDP datagram for GSO, because even
        // in the worst possible case scenario (where we send a CONNECTION_CLOSE in Initial, Handshake and 1-RTT),
        // we will only send 3 packets, which is well below typical MTU sizes. Even with potential ACK frames.
        for space in Space::iter() {
            if !self.conn.crypto.has_keys(space.into()) {
                continue;
            }

            // Check if we can coalesce another packet
            builder.debug_assert_coalesce_space();

            let space_id = SpaceId::new(space, path_id);
            builder.space_pad(space_id, false, self.conn);

            let mut packet_builder = PacketBuilder::new(
                self.now,
                space_id,
                rem_cid,
                &mut builder.buf,
                false, // not ack eliciting
                self.conn,
            )?;
            builder.last_packet_number = Some(packet_builder.exact_number);

            // Encode ACKs before the ConnectionClose message, to give the receiver
            // a better approximate on what data has been processed. This is
            // especially important with ack delay, since the peer might not
            // have gotten any other ACK for the data earlier on.
            let mut stats = self.conn.paths.get_mut(path_id)?.stats.frame_tx;
            // safe: only spaces with keys reach here
            if !self
                .conn
                .pns(space_id)
                .unwrap()
                .pending_acks
                .ranges()
                .is_empty()
            {
                self.populate_acks(self.now, space_id, &mut packet_builder, &mut stats);
            }

            let path = self.conn.paths.get_mut(path_id)?;
            path.stats.frame_tx = stats;

            // Since there only 64 ACK frames there will always be enough space
            // to encode the ConnectionClose frame too. However we still have the
            // check here to prevent crashes if something changes.
            debug_assert!(
                packet_builder.frame_space_remaining() > ConnectionClose::SIZE_BOUND,
                "ACKs should leave space for ConnectionClose"
            );
            if ConnectionClose::SIZE_BOUND < packet_builder.frame_space_remaining() {
                use frame::Close;
                let max_frame_size = packet_builder.frame_space_remaining();
                let close = match self.conn.state.as_type() {
                    StateType::Closed => {
                        let reason = self.conn.state.as_closed().expect("state must be Closed");
                        let close: Close = reason.clone().into();
                        if space == Space::Data || close.is_transport_layer() {
                            close
                        } else {
                            // If the reason is an application error but we are in Initial or Handshake
                            // space (which cannot carry application-layer frames), we encode a generic
                            // CONNECTION_CLOSE frame with APPLICATION_ERROR error code and no reason.
                            Close::Connection(ConnectionClose {
                                error_code: TransportErrorCode::APPLICATION_ERROR,
                                frame_type: MaybeFrame::None,
                                reason: Bytes::new(),
                            })
                        }
                    }
                    StateType::Draining => Close::Connection(ConnectionClose {
                        error_code: TransportErrorCode::NO_ERROR,
                        frame_type: MaybeFrame::None,
                        reason: Bytes::new(),
                    }),
                    _ => unreachable!(
                        "tried to make a close packet when the connection wasn't closed"
                    ),
                };
                packet_builder.write_frame(close.encoder(max_frame_size), &mut path.stats.frame_tx);
            }

            // Finalize the connection if this is the last packet in the highest space
            // If it's a Short Header packet, it will be for sure the highest space. No need to check.
            if space == self.conn.highest_space {
                // Don't send another close packet
                self.conn.close = false;
                packet_builder.finish_and_track(self.now, self.conn, builder.pad);
                // `CONNECTION_CLOSE` is the final packet
                break;
            } else {
                // Send a close frame in every possible space for robustness, per RFC9000
                // "Immediate Close during the Handshake". Don't bother trying to send anything
                // else.
                packet_builder.finish_and_track(self.now, self.conn, PadDatagram::No);
            }
        }

        if builder.is_empty() {
            return None;
        }

        trace!("sending CONNECTION_CLOSE ({} bytes)", builder.len());
        self.conn.stats.udp_tx.on_sent(1, builder.len());

        let dscp = self.conn.dscp;
        let path_data = self.conn.path_data_mut(path_id);
        path_data.total_sent = path_data.total_sent.saturating_add(builder.len() as u64);

        Some(Transmit {
            source: path_data.addresses.local,
            destination: path_data.addresses.remote,
            dscp: path_data.dscp.or(dscp),
            ecn: path_data.sending_ecn.then_some(EcnCodepoint::Ect0),
            size: builder.len(),
            segment_size: None,
            path_id,
        })
    }

    /// Retrieves the active remote CID for the given path, or closes the path if exhausted
    fn active_remote_cid(&mut self, path_id: PathId) -> Option<ConnectionId> {
        if let Some(rem_cid) = self
            .conn
            .paths
            .get(path_id)
            .and_then(|p| p.rem_cid.active())
        {
            return Some(rem_cid);
        }

        // No active CID available
        if self.conn.abandoned_paths.contains(&path_id) {
            trace!(?path_id, "path already abandoned, skipping CID search");
        } else {
            let err = PathError::RemoteCidsExhausted;
            debug!(?err, %path_id, "no active CID for path");
            self.conn
                .events
                .push_back(Event::Path(PathEvent::LocallyClosed {
                    id: path_id,
                    error: err,
                }));
            let _ = self.conn.close_path_inner(
                self.now,
                path_id,
                TransportErrorCode::NO_CID_AVAILABLE_FOR_PATH,
            );
            self.conn.spaces[Space::Data]
                .pending
                .path_cids_blocked
                .insert(path_id);
        }
        None
    }

    /// Starts a new datagram, handling loss probes by clamping to min MTU.
    ///
    /// Returns `true` if max datagrams limit was reached, `false` otherwise.
    fn start_new_datagram(&mut self, space_id: SpaceId, builder: &mut DatagramBuilder) -> bool {
        if builder.limit_reached() {
            return true;
        }

        // safe: only spaces with keys are transmitted on, and keys imply a live PNS
        match self.conn.pns(space_id).unwrap().loss_probes {
            0 => builder.start_new_datagram(DatagramKind::Normal),
            _ => {
                // We need something to send for a tail-loss probe.
                let request_immediate_ack =
                    matches!(space_id, SpaceId::Data(_)) && self.conn.peer_supports_ack_frequency();
                self.maybe_queue_probe(space_id, request_immediate_ack);

                self.conn.pns_mut(space_id).unwrap().loss_probes -= 1;

                // Clamp the datagram to at most the minimum MTU to ensure that loss
                // probes can get through and enable recovery even if the path MTU
                // has shrank unexpectedly.
                builder.start_new_datagram(DatagramKind::LossProbe);
            }
        }
        trace!(count = builder.num_datagrams(), "new datagram started");
        false
    }

    /// Queue data for a tail loss probe (or anti-amplification deadlock prevention) packet
    ///
    /// Probes are sent similarly to normal packets when an expected ACK has not arrived. We never
    /// deem a packet lost until we receive an ACK that should have included it, but if a trailing
    /// run of packets (or their ACKs) are lost, this might not happen in a timely fashion. We send
    /// probe packets to force an ACK, and exempt them from congestion control to prevent a deadlock
    /// when the congestion window is filled with lost tail packets.
    ///
    /// We prefer to send new data, to make the most efficient use of bandwidth. If there's no data
    /// waiting to be sent, then we retransmit in-flight data to reduce odds of loss. If there's no
    /// in-flight data either, we're probably a client guarding against a handshake
    /// anti-amplification deadlock and we just make something up.
    #[hotpath::measure]
    fn maybe_queue_probe(&mut self, space_id: SpaceId, request_immediate_ack: bool) {
        let Some(pns) = self.conn.pns_mut(space_id) else {
            return;
        };
        if pns.loss_probes == 0 {
            return;
        }

        if request_immediate_ack {
            // The probe should be ACKed without delay (should only be used in the Data space and
            // when the peer supports the acknowledgement frequency extension)
            pns.immediate_ack_pending = true;
        }

        if !self.conn.spaces[space_id.space()]
            .pending
            .is_empty(&self.conn.streams)
        {
            // There's real data to send here, no need to make something up
            return;
        }

        // Retransmit the data of the oldest in-flight packet on this path
        // Field-level borrow: `self.conn.streams` and `self.conn.spaces` are read while
        // the PNS stays borrowed, so `Connection::pns_mut` cannot be used here
        let pns = match space_id {
            SpaceId::Data(path_id) => &mut self.conn.paths.get_mut(path_id).unwrap().pns,
            SpaceId::Initial | SpaceId::Handshake => {
                self.conn.handshake.pns_mut(space_id.space()).unwrap()
            }
        };
        for packet in pns.sent_packets.values_mut() {
            if !packet.retransmits.is_empty(&self.conn.streams) {
                // Remove retransmitted data from the old packet so we don't end up retransmitting
                // it *again* even if the copy we're sending now gets acknowledged.
                self.conn.spaces[space_id.space()].pending |= mem::take(&mut packet.retransmits);
                return;
            }
        }

        // Nothing new to send and nothing to retransmit, so fall back on a ping. This should only
        // happen in rare cases during the handshake when the server becomes blocked by
        // anti-amplification.
        if !pns.immediate_ack_pending {
            pns.ping_pending = true;
        }
    }

    /// Populates a packet with frames and tracks ACKs sent.
    ///
    /// Returns the frames that will be sent in the packet.
    #[hotpath::measure]
    fn fill_packet(
        &mut self,
        space_id: SpaceId,
        is_backup: bool,
        builder: &mut PacketBuilder,
        sendable_frames: SendableFrames,
    ) {
        self.populate_packet(self.now, space_id, is_backup, builder);
        let path_id = space_id.path();

        // ACK-only packets should only be sent when explicitly allowed. If we write them due to
        // any other reason, there is a bug which leads to one component announcing write
        // readiness while not writing any data. This degrades performance. The condition is
        // only checked if the full MTU is available and when potentially large fixed-size
        // frames aren't queued, so that lack of space in the datagram isn't the reason for just
        // writing ACKs.
        debug_assert!(
            !(builder.sent_frames().is_ack_only(&self.conn.streams)
                && !sendable_frames.acks
                && sendable_frames.other
                && sendable_frames.path_exclusive
                && builder.segment_size() == self.conn.path_data(path_id).current_mtu() as usize
                && self
                    .conn
                    .datagrams
                    .pending_data(&self.conn.steering, path_id)
                    == 0),
            "SendableFrames was {sendable_frames:?}, but only ACKs have been written"
        );

        if builder.sent_frames().largest_acked.is_some() {
            self.conn
                .pns_mut(space_id)
                .unwrap()
                .pending_acks
                .acks_sent();
            self.conn.timers.stop((path_id, BaseTimer::MaxAckDelay));
        }
    }

    /// Populates a packet with frames
    ///
    /// This tries to fit as many frames as possible into the packet.
    ///
    /// *path_exclusive_only* means to only build frames which can only be sent on this
    /// path. This is used in multipath for backup paths while there is still an active
    /// path.
    ///
    /// # Panics
    ///
    /// Panics if `path_id` does not correspond to an existing path, or if the path is
    /// not yet active.
    #[hotpath::measure]
    fn populate_packet(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        path_exclusive_only: bool,
        builder: &mut PacketBuilder,
    ) {
        let path_id = space_id.path();
        let multipath = matches!(space_id, SpaceId::Data(_)) && self.conn.multipath_enabled();
        let path_id_size_bound = if multipath { frame::MP_SIZE_BOUND } else { 0 };
        let mut stats = self
            .conn
            .paths
            .get_mut(path_id)
            .expect("path must exist to populate packet")
            .stats
            .frame_tx;

        // PATH_ABANDON
        while !path_exclusive_only
            && multipath
            && builder.frame_space_remaining() > frame::PathAbandon::SIZE_BOUND
        {
            let (path_id, error_code) = match self.conn.spaces[space_id.space()]
                .pending
                .path_abandons
                .iter()
                .next()
            {
                Some((&to_be_abandoned_path_id, &error_code))
                    // the current path should never be used for closing itself
                    if to_be_abandoned_path_id != path_id =>
                {
                    (to_be_abandoned_path_id, error_code)
                }
                _ => break,
            };

            let frame = frame::PathAbandon {
                path_id,
                error_code,
            };
            builder.write_frame(frame, &mut stats);

            // Handle any potential in-transit packets: wait at least 3 PTOs before dropping the path.
            // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-21#spurious-stateless-reset
            self.conn.timers.set(
                (path_id, BaseTimer::AbandonConfirm),
                now + 3 * self.conn.pto_max_path(Space::Data),
            );
            self.conn.spaces[space_id.space()]
                .pending
                .path_abandons
                .remove(&path_id);
        }

        let path = self.conn.paths.get_mut(path_id).unwrap(); // safe: checked existence above
        let Some(data) = path.data.active_mut() else {
            unreachable!("path must be active to populate packet");
        };
        // The PNS must match the packet's space: recording an Initial or Handshake packet
        // in the path's Data PNS would corrupt loss detection for it.
        // safe: only spaces with keys are populated
        let pns = match space_id {
            SpaceId::Data(_) => &mut path.pns,
            SpaceId::Initial | SpaceId::Handshake => {
                self.conn.handshake.pns_mut(space_id.space()).unwrap()
            }
        };
        let packet_space = &mut self.conn.spaces[space_id.space()];
        let is_0rtt = matches!(space_id, SpaceId::Data(_))
            && !self.conn.crypto.has_keys(space_id.space().into());
        pns.pending_acks.maybe_ack_non_eliciting();

        // HANDSHAKE_DONE
        if !is_0rtt
            && !path_exclusive_only
            && mem::replace(&mut packet_space.pending.handshake_done, false)
        {
            builder.write_frame(frame::HandshakeDone, &mut stats);
        }

        // PATH_RESPONSE
        if builder.frame_space_remaining() > frame::PathResponse::SIZE_BOUND
            && matches!(space_id, SpaceId::Data(_))
        {
            if let Some(token) = data.path_responses.pop_on_path(data.addresses.remote) {
                builder.write_frame(frame::PathResponse(token), &mut stats);
                builder.require_padding();
            }
        }

        // PATH_CHALLENGE
        if builder.frame_space_remaining() > frame::PathChallenge::SIZE_BOUND
            && matches!(space_id, SpaceId::Data(_))
        {
            // Transmit challenges with every outgoing frame on an unvalidated path
            if let Some(token) = data.challenge {
                // But only send a packet solely for that purpose at most once
                data.challenge_pending = false;
                builder.write_frame(frame::PathChallenge(token), &mut stats);
                builder.require_padding();
            }
        }

        // PING
        if mem::replace(&mut pns.ping_pending, false) {
            builder.write_frame(frame::Ping, &mut stats);
        }

        // IMMEDIATE_ACK
        if mem::replace(&mut pns.immediate_ack_pending, false) {
            builder.write_frame(frame::ImmediateAck, &mut stats);
        }

        // ACK
        if pns.pending_acks.can_send() {
            self.populate_acks(now, space_id, builder, &mut stats);
        }
        let rtt = self
            .conn
            .path_mut(path_id)
            .expect("path must exist to populate packet")
            .rtt
            .get();
        let packet_space = &mut self.conn.spaces[space_id.space()];

        // ACK_FREQUENCY
        if !path_exclusive_only && mem::replace(&mut packet_space.pending.ack_frequency, false) {
            let sequence_number = self.conn.ack_frequency.next_sequence_number();

            // Safe to unwrap because this is always provided when ACK frequency is enabled
            let config = self.conn.config.ack_frequency_config.as_ref().unwrap();

            // Ensure the delay is within bounds to avoid a PROTOCOL_VIOLATION error
            let max_ack_delay = self.conn.ack_frequency.candidate_max_ack_delay(
                rtt,
                config,
                &self.conn.peer_params,
            );

            let frame = frame::AckFrequency {
                sequence: sequence_number,
                ack_eliciting_threshold: config.ack_eliciting_threshold,
                request_max_ack_delay: max_ack_delay.as_micros().try_into().unwrap_or(VarInt::MAX),
                reordering_threshold: config.reordering_threshold,
            };
            builder.write_frame(frame, &mut stats);

            self.conn
                .ack_frequency
                .ack_frequency_sent(builder.exact_number, max_ack_delay);
        }

        // CRYPTO
        while !is_0rtt
            && !path_exclusive_only
            && builder.frame_space_remaining() > Crypto::SIZE_BOUND
        {
            let mut frame = match packet_space.pending.crypto.pop_front() {
                Some(x) => x,
                None => break,
            };

            // Calculate the maximum amount of crypto data we can store in the buffer.
            // Since the offset is known, we can reserve the exact size required to encode it.
            // For length we reserve 2bytes which allows to encode up to 2^14,
            // which is more than what fits into normally sized QUIC frames.
            let max_crypto_data_size = builder.frame_space_remaining()
                - 1 // Frame Type
                - VarInt::size(unsafe { VarInt::from_u64_unchecked(frame.offset) })
                - 2; // Maximum encoded length for frame size, given we send less than 2^14 bytes

            let len = frame
                .data
                .len()
                .min(2usize.pow(14) - 1)
                .min(max_crypto_data_size);

            let data = frame.data.split_to(len);
            let truncated = Crypto {
                offset: frame.offset,
                data,
            };
            builder.write_frame(truncated, &mut stats);
            if !frame.data.is_empty() {
                frame.offset += len as u64;
                packet_space.pending.crypto.push_front(frame);
            }
        }

        // CONTROL STREAM frames
        if matches!(space_id, SpaceId::Data(_)) {
            self.conn
                .streams
                .write_control_frames(builder, &mut packet_space.pending, &mut stats);
        }

        // 1-RTT MPQUIC frames
        if !path_exclusive_only && multipath {
            // PATH_STATUS_AVAILABLE or PATH_STATUS_BACKUP
            while builder.frame_space_remaining() > PathStatus::SIZE_BOUND {
                let path_id = match packet_space.pending.path_status_updates.iter().next() {
                    Some(x) => *x,
                    None => break,
                };
                packet_space.pending.path_status_updates.remove(&path_id);
                let Some(data) = self
                    .conn
                    .paths
                    .get_mut(path_id)
                    .and_then(|p| p.data.active_mut())
                else {
                    // Path was removed before we could send the update, skip it
                    continue;
                };
                let status = data.path_status.local_status();
                let next_sequence = data.path_status.next_sequence();
                builder.write_frame(status.to_frame(path_id, next_sequence), &mut stats);
            }

            // MAX_PATH_ID
            if packet_space.pending.max_path_id
                && builder.frame_space_remaining() > frame::MP_SIZE_BOUND
            {
                packet_space.pending.max_path_id = false;
                builder.write_frame(frame::MaxPathId(self.conn.local_max_path_id), &mut stats);
            }

            // PATHS_BLOCKED
            if packet_space.pending.paths_blocked
                && builder.frame_space_remaining() > frame::MP_SIZE_BOUND
            {
                packet_space.pending.paths_blocked = false;
                builder.write_frame(frame::PathsBlocked(self.conn.rem_max_path_id), &mut stats);
            }

            // PATH_CIDS_BLOCKED
            while builder.frame_space_remaining() > frame::PathCidsBlocked::SIZE_BOUND {
                let blocked_path_id = match packet_space.pending.path_cids_blocked.iter().next() {
                    Some(x) => *x,
                    None => break,
                };
                packet_space
                    .pending
                    .path_cids_blocked
                    .remove(&blocked_path_id);
                let next_sequence = match self.conn.paths.get(blocked_path_id) {
                    Some(path) => path.rem_cid.active_seq() + 1,
                    None => 0,
                };

                let frame = frame::PathCidsBlocked {
                    path_id: blocked_path_id,
                    next_sequence,
                };
                builder.write_frame(frame, &mut stats);
            }
        }

        // NEW_CONNECTION_ID or PATH_NEW_CONNECTION_ID if multipath is enabled
        while !path_exclusive_only
            && builder.frame_space_remaining()
                > path_id_size_bound + frame::NewConnectionId::SIZE_BOUND
        {
            let issued = match packet_space.pending.new_cids.pop() {
                Some(x) => x,
                None => break,
            };

            let Some(retire_prior_to) = self
                .conn
                .paths
                .get(issued.path_id)
                .map(|p| p.local_cid.retire_prior_to())
            else {
                // A NEW_CONNECTION_ID was issued for a path with no CID state, ignore it
                continue;
            };
            let frame = frame::NewConnectionId {
                path_id: multipath.then_some(issued.path_id),
                sequence: issued.sequence,
                retire_prior_to,
                id: issued.id,
                reset_token: issued.reset_token,
            };
            builder.write_frame(frame, &mut stats);
            builder.retransmits_mut().new_cids.push(issued);
        }

        // RETIRE_CONNECTION_ID or PATH_RETIRE_CONNECTION_ID if multipath is enabled
        while !path_exclusive_only
            && builder.frame_space_remaining()
                > path_id_size_bound + frame::RetireConnectionId::SIZE_BOUND
        {
            let ret = match packet_space.pending.retire_cids.pop() {
                Some(x) => x,
                None => break,
            };
            let frame = frame::RetireConnectionId {
                path_id: multipath.then_some(ret.0),
                sequence: ret.1,
            };
            builder.write_frame(frame, &mut stats);
        }

        // DATAGRAM
        let mut sent_datagrams = false;
        while !path_exclusive_only
            && builder.frame_space_remaining() > frame::Datagram::SIZE_BOUND
            && matches!(space_id, SpaceId::Data(_))
        {
            match self
                .conn
                .datagrams
                .write(builder, &self.conn.steering, path_id, &mut stats)
            {
                true => {
                    sent_datagrams = true;
                }
                false => break,
            }
        }
        if self.conn.datagrams.send_blocked && sent_datagrams {
            self.conn.events.push_back(Event::DatagramsUnblocked);
            self.conn.datagrams.send_blocked = false;
        }

        // NEW_TOKEN
        if !path_exclusive_only {
            while let Some(remote_addr) = packet_space.pending.new_tokens.pop() {
                debug_assert_eq!(space_id.space(), Space::Data);
                let ConnectionSide::Server { server_config } = &self.conn.side else {
                    panic!("NEW_TOKEN frames should not be enqueued by clients");
                };

                if remote_addr
                    != self
                        .conn
                        .paths
                        .get(path_id)
                        .and_then(|p| p.data.active())
                        .map(|d| d.addresses.remote)
                        .unwrap()
                {
                    // NEW_TOKEN frames contain tokens bound to a client's IP address, and are only
                    // useful if used from the same IP address.  Thus, we abandon enqueued NEW_TOKEN
                    // frames upon a path change. Instead, when the new path becomes validated,
                    // NEW_TOKEN frames may be enqueued for the new path instead.
                    continue;
                }

                let token = Token::new(
                    TokenPayload::Validation {
                        ip: remote_addr.ip(),
                        issued: server_config.time_source.now(),
                    },
                    &mut self.conn.rng,
                );
                let new_token = frame::NewToken {
                    token: token.encode(&*server_config.token_key).into(),
                };

                if builder.frame_space_remaining() < new_token.size() {
                    self.conn.spaces[space_id.space()]
                        .pending
                        .new_tokens
                        .push(remote_addr);
                    break;
                }

                builder.write_frame(new_token, &mut stats);
                builder.retransmits_mut().new_tokens.push(remote_addr);
            }
        }

        // STREAM
        if !path_exclusive_only && matches!(space_id, SpaceId::Data(_)) {
            self.conn.streams.write_stream_frames(
                builder,
                &self.conn.steering,
                path_id,
                self.conn.config.send_fairness,
                &mut stats,
            );
        }
        // safe: the path must exist to populate a packet and was checked at the start + is never removed while populating
        self.conn.paths.get_mut(path_id).unwrap().stats.frame_tx = stats;
    }

    /// Write pending ACKs into a buffer
    ///
    /// This method assumes ACKs are pending, and should only be called if
    /// `!PendingAcks::ranges().is_empty()` returns `true` and that `pns(path_id)` returns `Some`.
    #[hotpath::measure]
    pub(in crate::connection) fn populate_acks(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        builder: &mut PacketBuilder,
        stats: &mut FrameStats,
    ) {
        let path_id = space_id.path();
        let multipath = matches!(space_id, SpaceId::Data(_)) && self.conn.multipath_enabled();

        #[cfg(feature = "recv-ts")]
        let recv_timestamps = self
            .conn
            .path_data_mut(path_id)
            .ack_timestamp_builder
            .as_mut()
            .and_then(|ack_builder| {
                if builder.short_header {
                    Some(ack_builder.prepare())
                } else {
                    None
                }
            });

        let path = self
            .conn
            .paths
            .get(path_id)
            .expect("populate_acks called with nonexistent path");
        // safe: ACKs are only populated for spaces with keys, and keys imply a live PNS
        let pns = match space_id {
            SpaceId::Data(_) => &path.pns,
            SpaceId::Initial | SpaceId::Handshake => {
                self.conn.handshake.pns(space_id.space()).unwrap()
            }
        };
        let ranges = pns.pending_acks.ranges();
        debug_assert!(!ranges.is_empty());

        // 0-RTT packets must never carry acks (which would have to be of handshake packets)
        debug_assert!(
            self.conn.crypto.has_keys(space_id.space().into()),
            "tried to send ACK in 0-RTT"
        );
        let ecn = path.receiving_ecn.then_some(&pns.ecn_counters);

        let delay_micros = pns.pending_acks.ack_delay(now).as_micros() as u64;

        // TODO: This should come from `TransportConfig` if that gets configurable.
        let ack_delay_exp = TransportParameters::default().ack_delay_exponent;
        let delay = delay_micros >> ack_delay_exp.into_inner();

        let ack = Ack::encoder(
            multipath.then_some(path_id),
            delay as _,
            pns.pending_acks.ranges(),
            ecn,
            #[cfg(feature = "recv-ts")]
            recv_timestamps,
        );

        builder.write_frame(ack, stats);
    }

    /// Queues an ACK_FREQUENCY frame if the peer supports it and RTT warrants update.
    #[hotpath::measure]
    fn check_ack_frequency(&mut self) {
        if let Some(config) = &self.conn.config.ack_frequency_config {
            // Use minimum RTT across all active paths
            let rtt = self
                .conn
                .paths
                .values()
                .filter_map(|p| p.data.active())
                .map(|d| d.rtt.get())
                .min()
                .unwrap_or(Duration::ZERO);
            self.conn.spaces[Space::Data].pending.ack_frequency = self
                .conn
                .ack_frequency
                .should_send_ack_frequency(rtt, config, &self.conn.peer_params)
                && self.conn.highest_space == Space::Data
                && self.conn.peer_supports_ack_frequency();
        }
    }

    /// Updates the congestion controller after sending and marks app-limited if needed
    #[hotpath::measure]
    fn finalize_transmit(&mut self, path_id: PathId, builder: &DatagramBuilder) {
        // Update congestion controller
        if let Some(last_packet_number) = builder.last_packet_number {
            if let Some(path_data) = self
                .conn
                .paths
                .get_mut(path_id)
                .and_then(|p| p.data.active_mut())
            {
                path_data
                    .congestion
                    .on_sent(self.now, builder.len() as u64, last_packet_number);

                self.conn.config.qlog_sink.emit_recovery_metrics(
                    path_data.pto_count,
                    path_data,
                    self.now,
                    self.conn.handshake.orig_rem_cid,
                );
            }
        }

        // Mark app-limited if we only sent ACKs or nothing
        let (data, largest_acked_packet) = match self.conn.paths.get_mut(path_id) {
            Some(path) if path.is_active() => {
                let acked = path.pns.largest_acked_packet;
                // safe: we know the path is active
                let data = path.data.active_mut().unwrap();
                (data, acked)
            }
            _ => return,
        };
        data.app_limited = (builder.only_acks || builder.is_empty()) && !builder.congestion_blocked;
        if data.app_limited {
            if let Some(number) = largest_acked_packet {
                data.rate_sampler.on_app_limited(number);
            }
        }
    }

    /// Send PATH_CHALLENGE for a previous path if necessary
    ///
    /// QUIC-TRANSPORT section 9.3.3
    /// <https://www.rfc-editor.org/rfc/rfc9000.html#name-off-path-packet-forwarding>
    fn send_prev_path_challenge(
        &mut self,
        now: Instant,
        builder: &mut DatagramBuilder,
        path_id: PathId,
    ) -> Option<Transmit> {
        let (prev_cid, prev_path) = self.conn.paths.get_mut(path_id)?.prev.as_mut()?;
        if !prev_path.challenge_pending {
            return None;
        }
        prev_path.challenge_pending = false;
        let token = prev_path
            .challenge
            .expect("previous path challenge pending without token");
        let destination = prev_path.addresses.remote;
        let source = prev_path.addresses.local;
        let dscp = prev_path.dscp;
        debug_assert_eq!(
            self.conn.highest_space,
            Space::Data,
            "PATH_CHALLENGE queued without 1-RTT keys"
        );
        builder.start_new_datagram(DatagramKind::Probe(MIN_INITIAL_SIZE));

        // Use the previous CID to avoid linking the new path with the previous path. We
        // don't bother accounting for possible retirement of that prev_cid because this is
        // sent once, immediately after migration, when the CID is known to be valid. Even
        // if a post-migration packet caused the CID to be retired, it's fair to pretend
        // this is sent first.
        debug_assert_eq!(builder.datagram_start_offset(), 0);
        let mut packet_builder = PacketBuilder::new(
            now,
            SpaceId::Data(path_id),
            *prev_cid,
            &mut builder.buf,
            false,
            self.conn,
        )?;
        builder.last_packet_number = Some(packet_builder.exact_number);
        packet_builder.write_frame_with_log_msg(
            frame::PathChallenge(token),
            &mut self.conn.paths.get_mut(path_id)?.stats.frame_tx,
            Some("validating previous path"),
        );

        // An endpoint MUST expand datagrams that contain a PATH_CHALLENGE frame
        // to at least the smallest allowed maximum datagram size of 1200 bytes,
        // unless the anti-amplification limit for the path does not permit
        // sending a datagram of this size
        packet_builder.pad_to(MIN_INITIAL_SIZE);

        packet_builder.finish(self.conn, now);
        self.conn.stats.udp_tx.on_sent(1, builder.len());

        Some(Transmit {
            source,
            destination,
            dscp: dscp.or(self.conn.dscp),
            ecn: None,
            size: builder.len(),
            segment_size: None,
            path_id,
        })
    }

    /// Returns true if there is a further packet to send on [`PathId::INITIAL`].
    ///
    /// In other words this is predicting whether the next call to
    /// [`Connection::space_can_send`] issued will return some frames to be sent. Including
    /// having to predict which packet number space it will be invoked with. This depends on
    /// how both [`Connection::poll_transmit_on_path`] and
    /// [`Connection::poll_transmit_path_space`] behave.
    ///
    /// This is needed to determine if packet coalescing can happen. Because the last packet
    /// in a datagram may need to be padded and thus we must know if another packet will
    /// follow or not.
    ///
    /// The next packet can be either in the same space, or in one of the following spaces
    /// on the same path. Because a 0-RTT packet can be coalesced with a 1-RTT packet and
    /// both are in the Data(PathId::ZERO) space. Previous spaces are not checked, because
    /// packets are built from Initial to Handshake to Data spaces.
    fn has_pending_packet(&mut self, current_space: Space, max_packet_size: usize) -> bool {
        // Number of bytes available for frames if this is a 1-RTT packet. We're guaranteed
        // to be able to send an individual frame at least this large in the next 1-RTT
        // packet. This could be generalized to support every space, but it's only needed to
        // handle large fixed-size frames, which only exist in 1-RTT (application
        // datagrams). We don't account for coalesced packets potentially occupying space
        // because frames can always spill into the next datagram.
        let mut space = current_space;
        loop {
            let can_send =
                self.space_can_send(SpaceId::new(space, PathId::INITIAL), max_packet_size, false);
            if !can_send.is_empty() {
                return true;
            }
            match space.next() {
                Some(next_space) => space = next_space,
                None => break,
            }
        }
        false
    }

    /// Indicate what types of frames are ready to send for the given space
    fn space_can_send(
        &mut self,
        space_id: SpaceId,
        packet_size: usize,
        is_backup: bool,
    ) -> SendableFrames {
        let path_id = space_id.path();
        let Some(path) = self.conn.paths.get(path_id) else {
            return SendableFrames::empty();
        };

        let frame_space_1rtt = packet_size.saturating_sub(
            self.conn
                .predict_1rtt_overhead(Some((path.pns.peek(), path_id))),
        );

        if self
            .conn
            .crypto
            .encryption_keys(space_id.space(), self.conn.side.side())
            .is_none()
        {
            // No keys available for this space
            return SendableFrames::empty();
        }
        let mut can_send = {
            // safe: the keys for this space were just verified, and keys imply a live PNS
            let pns = match space_id {
                SpaceId::Data(_) => &path.pns,
                SpaceId::Initial | SpaceId::Handshake => {
                    self.conn.handshake.pns(space_id.space()).unwrap()
                }
            };
            let path_exclusive = pns.ping_pending || pns.immediate_ack_pending;

            SendableFrames {
                acks: pns.pending_acks.can_send(),
                other: !is_backup
                    && !self.conn.spaces[space_id.space()]
                        .pending
                        .is_empty(&self.conn.streams)
                    || path_exclusive,
                path_exclusive,
            }
        };

        if let SpaceId::Data(_) = space_id {
            can_send |= self.can_send_1rtt(path_id, frame_space_1rtt, is_backup);
        }

        can_send
    }

    /// Whether we have 1-RTT data to send
    ///
    /// This checks for frames that can only be sent in the data space (1-RTT):
    /// - Pending PATH_CHALLENGE frames on the active and previous path if just migrated.
    /// - Pending PATH_RESPONSE frames.
    /// - Pending data to send in STREAM frames.
    /// - Pending DATAGRAM frames to send.
    ///
    /// See also [`PacketSpace::can_send`] which keeps track of all other frame types that
    /// may need to be sent.
    #[hotpath::measure]
    fn can_send_1rtt(&self, path_id: PathId, max_size: usize, is_backup: bool) -> SendableFrames {
        let path_exclusive = self.conn.paths.get(path_id).is_some_and(|path| {
            path.data.active().is_some_and(|d| {
                d.challenge_pending
                    || path
                        .prev
                        .as_ref()
                        .is_some_and(|(_, path)| path.challenge_pending)
                    || !d.path_responses.is_empty()
            })
        });

        let steering = &self.conn.steering;
        let other = !is_backup && self.conn.streams.can_send_stream_data(steering, path_id)
            || self
                .conn
                .datagrams
                .has_fitting_datagram(steering, path_id, max_size);

        SendableFrames {
            acks: false,
            other,
            path_exclusive,
        }
    }

    /// Finishes a packet with appropriate padding and GSO handling.
    ///
    /// Returns whether the datagram is done, clipped, or truncated. When the
    /// datagram is closed (i.e. `!coalesce`), `pad` is reset to
    /// [`PadDatagram::No`] so the next datagram starts with a clean state.
    #[hotpath::measure]
    fn finish_packet(
        &mut self,
        coalesce: bool,
        pad: &mut PadDatagram,
        builder: PacketBuilder,
    ) -> PacketResult {
        if coalesce {
            // We can append/coalesce the next packet into the current
            // datagram. Finish the current packet without adding extra padding.
            builder.finish_and_track(self.now, self.conn, PadDatagram::No);
            return PacketResult::Done;
        }

        let pad_datagram = std::mem::replace(pad, PadDatagram::No);
        let first_datagram = builder.first_datagram();

        // We need a new datagram for the next packet. Finish the current packet
        // with padding.
        if !first_datagram && matches!(pad_datagram, PadDatagram::No) {
            // If too many padding bytes would be required to continue the
            // GSO batch after this packet, end the GSO batch here. Ensures
            // that fixed-size frames with heterogeneous sizes
            // (e.g. application datagrams) won't inadvertently waste large
            // amounts of bandwidth.
            if builder.gso_padding_exceeds(MAX_PADDING) {
                trace!(
                    "GSO truncated by demand for {} padding bytes",
                    builder.coalesce_headroom()
                );
                builder.finish_and_track(self.now, self.conn, PadDatagram::No);
                return PacketResult::GsoInterrupt;
            }

            // Pad the current datagram to GSO segment size so it can be
            // included in the GSO batch.
            builder.finish_and_track(self.now, self.conn, PadDatagram::ToSegmentSize);
        } else {
            builder.finish_and_track(self.now, self.conn, pad_datagram);
        }

        // For the first datagram, the datagram size should be clipped
        // to the actual packet size
        if first_datagram {
            PacketResult::Clip
        } else {
            PacketResult::Done
        }
    }

    /// Checks if creating a new datagram would be blocked by congestion control
    #[hotpath::measure]
    fn path_congestion_check(
        &mut self,
        space_id: SpaceId,
        buf: &TransmitBuf<'_>,
        can_send: &SendableFrames,
        now: Instant,
    ) -> PathBlocked {
        let is_server = self.conn.side().is_server();
        let path_id = space_id.path();
        let path = match self.conn.paths.get_mut(path_id) {
            Some(path) if path.data.active().is_some() => path,
            Some(_) | None => {
                trace!(%space_id, "unknown path");
                return PathBlocked::Unknown;
            }
        };

        // Anti-amplification is only based on `total_sent`, which gets updated after
        // the transmit is sent. Therefore we pass the amount of bytes for datagrams
        // that are already created, as well as 1 byte for starting another datagram. If
        // there is any anti-amplification budget left, we always allow a full MTU to be
        // sent (see https://github.com/quinn-rs/quinn/issues/1082).
        if is_server
            && path
                .data
                .active()
                .unwrap() // safe: checked above
                .anti_amplification_blocked(buf.len() as u64 + 1)
        {
            trace!(%space_id, "blocked by anti-amplification");
            return PathBlocked::AntiAmplification;
        }

        // Congestion control and pacing checks
        // Tail loss probes must not be blocked by congestion, or a deadlock could arise.
        let loss_probes = match space_id {
            SpaceId::Data(_) => path.pns.loss_probes,
            SpaceId::Initial | SpaceId::Handshake => self
                .conn
                .handshake
                .pns(space_id.space())
                .map_or(0, |pns| pns.loss_probes),
        };
        if !can_send.other || loss_probes > 0 {
            return PathBlocked::No;
        }

        // safe if here as checked above
        let bytes_to_send = buf.segment_size() as u64;
        let path_data = path.data.active_mut().unwrap();
        if path_data.in_flight.bytes + bytes_to_send > path_data.congestion.window() {
            trace!(%space_id, "blocked by congestion control");
            return PathBlocked::CongestionWindow;
        }

        // Check whether the next datagram is blocked by pacing
        let smoothed_rtt = path_data.rtt.get();
        let current_mtu = path_data.current_mtu();
        if let Some(delay) =
            path_data
                .congestion
                .delay(smoothed_rtt, bytes_to_send, current_mtu, now)
        {
            self.conn.timers.set((path_id, BaseTimer::Pacing), delay);
            trace!(%space_id, "blocked by pacing");
            return PathBlocked::Pacing;
        }

        PathBlocked::No
    }
}

/// State machine for transmission phases
///
/// Controls which code path is taken during packet transmission,
/// enabling optimizations for post-handshake connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TransmitPhase {
    /// During handshake: uses space loop, supports coalescing, handles Initial padding
    Handshake,
    /// Post-handshake: only [`Space::Data`], no coalescing, multipath enabled
    Established,
    /// Connection closing: send CONNECTION_CLOSE in appropriate spaces
    Closing,
}

/// Result of finishing a packet in [`Transmitter::finish_packet`]
enum PacketResult {
    /// Packet finished, continue transmission loop
    Done,
    /// First datagram finished, segment size must be clipped before continuing
    Clip,
    /// GSO batch truncated due to excessive padding, break loop
    GsoInterrupt,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum PathBlocked {
    No,
    AntiAmplification,
    CongestionWindow,
    Pacing,
    Unknown,
}

#[derive(Default)]
pub(super) struct SentFrames {
    retransmits: ThinRetransmits,
    largest_acked: Option<u64>,
    stream_frames: StreamMetaVec,
    /// Whether the packet contains non-retransmittable frames (like datagrams)
    non_retransmits: bool,
    requires_padding: bool,
}

impl SentFrames {
    /// Returns whether the packet contains only ACKs
    fn is_ack_only(&self, streams: &StreamsState) -> bool {
        self.largest_acked.is_some()
            && !self.non_retransmits
            && self.stream_frames.is_empty()
            && self.retransmits.is_empty(streams)
    }

    /// Returns whether the packet contains no frames or was not yet processed
    #[allow(dead_code)]
    fn is_empty(&self, streams: &StreamsState) -> bool {
        self.largest_acked.is_none()
            && self.stream_frames.is_empty()
            && self.retransmits.is_empty(streams)
            && !self.non_retransmits
            && !self.requires_padding
    }

    fn retransmits_mut(&mut self) -> &mut Retransmits {
        self.retransmits.get_or_create()
    }

    fn record_sent_frame(&mut self, frame: frame::EncodableFrame<'_>) {
        use frame::EncodableFrame::*;
        match frame {
            Ping(_) => self.non_retransmits = true,
            Ack(ack) => self.largest_acked = ack.ranges.max(),
            ResetStream(reset) => self
                .retransmits_mut()
                .reset_stream
                .push((reset.id, reset.error_code)),
            StopSending(stop_sending) => self.retransmits_mut().stop_sending.push(stop_sending),
            Crypto(crypto) => self.retransmits_mut().crypto.push_back(crypto),
            NewToken(_) => {}
            StreamMeta(stream_meta_encoder) => self.stream_frames.push(stream_meta_encoder.meta),
            MaxData(_) => self.retransmits_mut().max_data = true,
            MaxStreamData(max) => {
                self.retransmits_mut().max_stream_data.insert(max.id);
            }
            MaxStreams(max_streams) => {
                self.retransmits_mut().max_stream_id[max_streams.dir as usize] = true
            }
            NewConnectionId(_) => {}
            RetireConnectionId(retire_cid) => self
                .retransmits_mut()
                .retire_cids
                .push((retire_cid.path_id.unwrap_or_default(), retire_cid.sequence)),
            PathChallenge(_) => self.non_retransmits = true,
            PathResponse(_) => self.non_retransmits = true,
            Close(_) => { /* non retransmittable, but after this we don't really care */ }
            HandshakeDone(_) => self.retransmits_mut().handshake_done = true,
            Datagram(_) => self.non_retransmits = true,
            AckFrequency(_) => self.retransmits_mut().ack_frequency = true,
            ImmediateAck(_) => self.non_retransmits = true,
            PathAbandon(path_abandon) => {
                self.retransmits_mut()
                    .path_abandons
                    .entry(path_abandon.path_id)
                    .or_insert(path_abandon.error_code);
            }
            PathStatus(status) => {
                self.retransmits_mut()
                    .path_status_updates
                    .insert(status.status().path_id);
            }
            MaxPathId(_) => self.retransmits_mut().max_path_id = true,
            PathsBlocked(_) => self.retransmits_mut().paths_blocked = true,
            PathCidsBlocked(path_cids_blocked) => {
                self.retransmits_mut()
                    .path_cids_blocked
                    .insert(path_cids_blocked.path_id);
            }
        }
    }
}

// The exact threshold is a bit arbitrary and might benefit from further tuning, though there's
// no universally optimal value.
const MAX_PADDING: usize = 32;
