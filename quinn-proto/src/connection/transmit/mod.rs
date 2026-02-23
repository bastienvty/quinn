//! Transmission logic for QUIC connections
//!
//! This module provides a state machine-based approach to packet transmission,
//! separating handshake and established connection phases for optimal performance.
//!
//! ## Architecture
//!
//! The transmission logic is organized by connection phase:
//! - **Handshake**: Uses epoch loop with coalescing (Initial, Handshake, Data)
//! - **Established**: Optimized 1-RTT only path (Phase 3)
//! - **Closing**: CONNECTION_CLOSE in appropriate epochs

use std::{
    num::NonZeroUsize,
    time::{Duration, Instant},
};

use crate::INITIAL_MTU;
use crate::MIN_INITIAL_SIZE;
use crate::Transmit;
use crate::TransportErrorCode;
use crate::cid_queue::CidQueue;
use crate::coding::BufMutExt;
use crate::connection::paths::{PathError, PathEvent, PathId, PathStatusType};
use crate::connection::{
    Connection, Event, MIN_PACKET_SPACE, PacketBuilder, PadDatagram, PathBlocked, SendableFrames,
    SentFrames, State, state, timer::Timer,
};
use crate::frame::{ConnectionClose, FrameStruct, FrameType};
use crate::packet::Epoch;
use crate::shared::{ConnectionId, EcnCodepoint};

pub(super) mod buffer;
pub(super) use buffer::TransmitBuf;
use bytes::Bytes;
use tracing::debug;
use tracing::trace;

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

    fn priority_path(&self) -> Option<PathId> {
        if !self.conn.multipath_enabled() {
            return Some(PathId::INITIAL);
        }
        for (path_id, path) in self.conn.active_paths() {
            if self.conn.abandoned_paths.contains(&path_id)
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
            if let Some(pns) = self.conn.spaces[Epoch::Data].pns(path_id) {
                if pns.immediate_ack_pending
                    || pns.pending_acks.immediate_ack_required()
                    || pns.ping_pending.contains(&path_id)
                    || pns.loss_probes > 0
                {
                    return Some(path_id);
                }
            }
        }
        None
    }

    /// Schedule a path for packet transmission using the configured packet scheduler
    fn schedule_path(&mut self, max_size: u64) -> Option<PathId> {
        // First handle priority paths (those with pending challenges or ACKs)
        if let Some(priority_path) = self.priority_path() {
            return Some(priority_path);
        }

        // If no packet scheduler is configured, it was not set correctly,
        // fall back to using the initial path
        let scheduler = self.conn.packet_scheduler.as_mut()?;

        // Preferring available over backup
        let mut has_available = false;
        let mut paths_to_schedule = Vec::new();

        // cannot use `self.conn.active_paths()` because of borrow checker
        for (path_id, path) in self
            .conn
            .paths
            .iter()
            .filter_map(|(id, p)| Some((id, p.data.active()?)))
        {
            if !self.conn.abandoned_paths.contains(&path_id) && path.validated {
                let status = path.path_status.effective_status();
                let is_available = matches!(status, PathStatusType::Available);

                let cwnd = path.congestion.window();
                let in_flight = path.in_flight.bytes;
                let mtu = path.current_mtu() as u64;
                let is_ready = !path.congested && cwnd > in_flight + max_size;

                let info = crate::scheduler::SchedulerPathInfo {
                    path_id,
                    rtt: &path.rtt,
                    cwnd,
                    in_flight,
                    mtu,
                    is_ready,
                };

                if is_available && !has_available {
                    // First available path found, clear any backup paths
                    has_available = true;
                    paths_to_schedule.clear();
                    paths_to_schedule.push(info);
                } else if is_available == has_available {
                    paths_to_schedule.push(info);
                }
            }
        }

        if paths_to_schedule.is_empty() {
            return None;
        }

        // Use the packet scheduler to select the best path
        scheduler.schedule(&paths_to_schedule, &self.conn.streams)
    }

    fn handshake(&mut self, buf: &mut Vec<u8>) -> Option<Transmit> {
        // Only the initial path is used during handshake phase
        let path_id = PathId::INITIAL;
        let mut epoch = Epoch::Initial;

        let mut transmit = TransmitBuf::new(
            buf,
            self.max_datagrams,
            self.conn.path_data(path_id).current_mtu().into(),
        );

        self.check_ack_frequency();

        // Whether this packet can be coalesced with another one in the same datagram.
        let mut coalesce = true;
        let mut only_sent_ack = true;
        let mut pad_datagram = PadDatagram::No;
        let mut congestion_blocked = false;
        let mut last_packet_number = None;
        let rem_cid = self.active_remote_cid(path_id)?;

        loop {
            let max_packet_size = if transmit.datagram_remaining_mut() > 0 {
                transmit.datagram_remaining_mut()
            } else {
                transmit.segment_size()
            };

            let can_send =
                self.conn
                    .space_can_send(self.now, epoch, path_id, max_packet_size, false);
            let path_should_send = {
                let needs_loss_probe = self.conn.spaces[epoch]
                    .ensure_pns(self.now, epoch, path_id, &mut self.conn.rng)
                    .loss_probes
                    > 0;
                !can_send.is_empty() || self.conn.spaces[epoch].crypto.is_some() && needs_loss_probe
            };

            if !path_should_send {
                if epoch < Epoch::Data {
                    epoch = epoch.next();
                    continue;
                } else {
                    // Nothing to do on this path
                    break;
                }
            }

            let send_blocked = if path_should_send && transmit.datagram_remaining_mut() == 0 {
                self.conn
                    .path_congestion_check(epoch, path_id, &transmit, &can_send, self.now)
            } else {
                PathBlocked::No
            };
            if send_blocked != PathBlocked::No {
                congestion_blocked = true;
                if epoch < Epoch::Data {
                    epoch = epoch.next();
                    continue;
                } else {
                    break;
                }
            }

            if transmit.datagram_remaining_mut() == 0 {
                if self.start_new_datagram(epoch, path_id, &mut transmit) {
                    break;
                }
                coalesce = true;
                pad_datagram = PadDatagram::No;
            }

            if transmit.datagram_start_offset() < transmit.len() {
                debug_assert!(transmit.datagram_remaining_mut() >= MIN_PACKET_SPACE);
            }

            //
            // From here on, we've determined that a packet will definitely be sent.
            //

            if self.conn.spaces[Epoch::Initial].crypto.is_some()
                && epoch == Epoch::Handshake
                && self.conn.side.is_client()
            {
                // A client stops both sending and processing Initial packets when it
                // sends its first Handshake packet.
                self.conn.discard_space(self.now, Epoch::Initial);
            }

            let mut builder = PacketBuilder::new(
                self.now,
                epoch,
                path_id,
                rem_cid,
                &mut transmit,
                can_send.other,
                self.conn,
            )?;
            last_packet_number = Some(builder.exact_number);
            coalesce = coalesce && !builder.short_header;

            if epoch == Epoch::Initial && (self.conn.side.is_client() || can_send.other) {
                // https://datatracker.ietf.org/doc/html/rfc9000#section-14.1
                pad_datagram |= PadDatagram::ToMinMtu;
            } else if epoch == Epoch::Data && self.conn.config.pad_to_mtu {
                pad_datagram |= PadDatagram::ToSegmentSize;
            }

            let sent_frames = self.populate_packet(
                epoch,
                path_id,
                false,
                &mut builder,
                can_send,
                &mut pad_datagram,
            );
            only_sent_ack = only_sent_ack && sent_frames.is_ack_only(&self.conn.streams);

            // Now we need to finish the packet. Before we do so we need to know if we will
            // be coalescing the next packet into this one, or will be ending the datagram
            // as well. Because if this is the last packet in the datagram more padding
            // might be needed because of the packet type, or to fill the GSO segment size.

            // Are we allowed to coalesce AND is there enough space for another packet in
            // this datagram AND is there another packet to send in this or the next space?
            let coalesce = coalesce
                && builder
                    .buf
                    .datagram_remaining_mut()
                    .saturating_sub(builder.predict_packet_end())
                    > MIN_PACKET_SPACE
                && self
                    .conn
                    .next_send_space(self.now, epoch, path_id, builder.buf, false)
                    .is_some();
            match self.finish_packet(coalesce, pad_datagram, builder, sent_frames) {
                PacketResult::Done => {}
                PacketResult::Clip => transmit.clip_datagram_size(),
                PacketResult::Truncated => break,
            }
        }

        self.finalize_transmit(
            path_id,
            last_packet_number,
            only_sent_ack,
            congestion_blocked,
            &transmit,
        );

        // We should be in the established state only briefly (and only on the client side),
        // so we do not handle MTU probe here.
        if transmit.is_empty() {
            return None;
        }

        self.conn
            .stats
            .udp_tx
            .on_sent(transmit.num_datagrams() as u64, transmit.len());
        let dscp = self.conn.dscp;
        let path_data = self.conn.path_data_mut(path_id);
        let destination = path_data.addresses.remote;
        trace!(
            segment_size = transmit.segment_size(),
            last_datagram_len = transmit.len() % transmit.segment_size(),
            ?destination,
            "sending {} bytes in {} datagrams during handshake phase",
            transmit.len(),
            transmit.num_datagrams()
        );
        path_data.total_sent = path_data.total_sent.saturating_add(transmit.len() as u64);

        Some(Transmit {
            source: path_data.addresses.local,
            destination,
            dscp,
            ecn: path_data.sending_ecn.then_some(EcnCodepoint::Ect0),
            size: transmit.len(),
            segment_size: match transmit.num_datagrams() {
                1 => None,
                _ => Some(transmit.segment_size()),
            },
            path_id,
        })
    }

    fn established_with_gso(&mut self, buf: &mut Vec<u8>) -> Option<Transmit> {
        debug_assert!(
            self.conn.state.is_established(),
            "discrepancy between transmit phase and connection state",
        );

        let max_size = self
            .conn
            .active_paths()
            .map(|(_, d)| d.current_mtu())
            .max()? as u64;

        // Use packet scheduler to select the best path for transmission
        let path_id = match self.schedule_path(max_size) {
            Some(path_id) => path_id,
            None => self.conn.paths.first().map(|(id, _)| id)?,
        };
        let epoch = Epoch::Data;

        let has_available_path = self
            .conn
            .active_paths()
            .any(|(_, d)| d.path_status.effective_status() == PathStatusType::Available);

        let mut transmit = TransmitBuf::new(
            buf,
            self.max_datagrams,
            self.conn.path_data(path_id).current_mtu().into(),
        );

        if let Some(challenge) =
            self.conn
                .send_prev_path_challenge(self.now, &mut transmit, path_id)
        {
            return Some(challenge);
        }

        self.check_ack_frequency();

        // Whether only ACKs were sent in this transmit operation
        let mut only_sent_ack = true;

        // Whether congestion control stopped the next packet from being sent. Further
        // packets could still be built, as e.g. tail-loss probes are not congestion
        // limited.
        let mut congestion_blocked = false;

        // The packet number of the last built packet
        let mut last_packet_number = None;

        // Check if there is at least one active CID to use for sending
        // TODO(@bastienvty): if fails, try another path
        let rem_cid = self.active_remote_cid(path_id)?;

        // Is the path backup when available paths exist?
        let is_backup = has_available_path
            && self.conn.path_data(path_id).path_status.effective_status()
                == PathStatusType::Backup;

        loop {
            if self.conn.paths.get(path_id).is_none() {
                // The path was removed while processing
                break;
            }

            // A new datagram is always started at each iteration of this loop
            // as we do not coalesce 1-RTT packets together.
            let max_packet_size = if transmit.datagram_remaining_mut() > 0 {
                tracing::warn!("1-RTT packet transmission should not coalesce packets");
                break;
            } else {
                transmit.segment_size()
            };

            let can_send =
                self.conn
                    .space_can_send(self.now, epoch, path_id, max_packet_size, is_backup);
            let path_should_send = {
                let path_should_send = if is_backup {
                    can_send.path_exclusive
                } else {
                    !can_send.is_empty()
                };
                let needs_loss_probe = self.conn.spaces[epoch]
                    .ensure_pns(self.now, epoch, path_id, &mut self.conn.rng)
                    .loss_probes
                    > 0;
                self.conn.spaces[epoch].crypto.is_some() && path_should_send || needs_loss_probe
            };

            let send_blocked = if path_should_send {
                self.conn
                    .path_congestion_check(epoch, path_id, &transmit, &can_send, self.now)
            } else {
                PathBlocked::No
            };
            if send_blocked != PathBlocked::No {
                trace!(?epoch, %path_id, ?send_blocked, "congestion blocked");
                congestion_blocked = true;
            }

            if !path_should_send || send_blocked != PathBlocked::No {
                // Nothing to do on this path
                if self.conn.spaces[epoch].crypto.is_some() {
                    trace!(?epoch, %path_id, "nothing to send");
                }
                break;
            }

            if self.start_new_datagram(epoch, path_id, &mut transmit) {
                break;
            }
            let mut pad_datagram = PadDatagram::No;

            //
            // From here on, we've determined that a packet will definitely be sent.
            //

            if let Some(ref mut prev) = self.conn.prev_crypto {
                prev.update_unacked = false;
            }

            let mut builder = PacketBuilder::new(
                self.now,
                epoch,
                path_id,
                rem_cid,
                &mut transmit,
                can_send.other,
                self.conn,
            )?;
            last_packet_number = Some(builder.exact_number);

            if self.conn.config.pad_to_mtu {
                pad_datagram |= PadDatagram::ToSegmentSize;
            }

            // Send an off-path PATH_RESPONSE. Prioritized over on-path data to ensure that
            // path validation can occur while the link is saturated.
            if builder.buf.num_datagrams() == 1 {
                let path_data = self.conn.path_data_mut(path_id);
                let local = path_data.addresses.local;
                if let Some((token, remote)) = path_data
                    .path_responses
                    .pop_off_path(path_data.addresses.remote)
                {
                    // TODO(flub): We need to use the right CID!  We shouldn't use the same
                    //    CID as the current active one for the path.  Though see also
                    //    https://github.com/quinn-rs/quinn/issues/2184
                    trace!("PATH_RESPONSE {:08x} (off-path)", token);
                    builder.frame_space_mut().write(FrameType::PATH_RESPONSE);
                    builder.frame_space_mut().write(token);
                    self.conn.stats.frame_tx.path_response += 1;
                    builder.pad_to(MIN_INITIAL_SIZE);
                    builder.finish_and_track(
                        self.now,
                        self.conn,
                        SentFrames {
                            non_retransmits: true,
                            ..SentFrames::default()
                        },
                        PadDatagram::ToMinMtu,
                    );
                    self.conn.stats.udp_tx.on_sent(1, transmit.len());
                    return Some(Transmit {
                        source: local,
                        destination: remote,
                        dscp: self.conn.dscp,
                        ecn: None,
                        size: buf.len(),
                        segment_size: None,
                        path_id,
                    });
                }
            }

            let sent_frames = self.populate_packet(
                epoch,
                path_id,
                is_backup,
                &mut builder,
                can_send,
                &mut pad_datagram,
            );
            only_sent_ack = only_sent_ack && sent_frames.is_ack_only(&self.conn.streams);

            // We cannot coalesce 1-RTT packets together, we can however fill a packet with frames
            // up to its maximum size. If we need a new datagram for the next packet, this means that
            // we need to finish the current packet with/without padding.
            match self.finish_packet(false, pad_datagram, builder, sent_frames) {
                PacketResult::Done => {}
                PacketResult::Clip => transmit.clip_datagram_size(),
                PacketResult::Truncated => break,
            }
        }

        self.finalize_transmit(
            path_id,
            last_packet_number,
            only_sent_ack,
            congestion_blocked,
            &transmit,
        );

        // Send MTU probe if necessary
        if transmit.is_empty() {
            let Some(pns) = self.conn.spaces[epoch].pns(path_id) else {
                return None;
            };

            let next_pn = pns.peek();
            let probe_size = self
                .conn
                .path_data_mut(path_id)
                .mtud
                .poll_transmit(self.now, next_pn)?;

            // We are definitely sending a DPLPMTUD probe.
            debug_assert_eq!(transmit.num_datagrams(), 0);
            transmit.start_new_datagram_with_size(probe_size as usize);

            let mut builder = PacketBuilder::new(
                self.now,
                epoch,
                path_id,
                rem_cid,
                &mut transmit,
                true,
                self.conn,
            )?;

            // We implement MTU probes as ping packets padded up to the probe size
            trace!(?probe_size, "writing MTUD probe via PING");
            builder.frame_space_mut().write(FrameType::PING);
            self.conn.stats.frame_tx.ping += 1;

            // If supported by the peer, we want no delays to the probe's ACK
            if self.conn.peer_supports_ack_frequency() {
                trace!("IMMEDIATE_ACK");
                builder.frame_space_mut().write(FrameType::IMMEDIATE_ACK);
                self.conn.stats.frame_tx.immediate_ack += 1;
            }

            builder.finish_and_track(
                self.now,
                self.conn,
                SentFrames {
                    non_retransmits: true,
                    ..Default::default()
                },
                PadDatagram::ToSize(probe_size),
            );

            self.conn
                .stats
                .paths
                .entry(path_id)
                .or_default()
                .sent_plpmtud_probes += 1;
        }

        self.conn
            .stats
            .udp_tx
            .on_sent(transmit.num_datagrams() as u64, transmit.len());
        let dscp = self.conn.dscp;
        let path_data = self.conn.path_data_mut(path_id);
        let destination = path_data.addresses.remote;
        trace!(
            segment_size = transmit.segment_size(),
            last_datagram_len = transmit.len() % transmit.segment_size(),
            ?destination,
            "sending {} bytes in {} datagrams",
            transmit.len(),
            transmit.num_datagrams()
        );
        path_data.total_sent = path_data.total_sent.saturating_add(transmit.len() as u64);

        Some(Transmit {
            source: path_data.addresses.local,
            destination,
            dscp,
            ecn: path_data.sending_ecn.then_some(EcnCodepoint::Ect0),
            size: transmit.len(),
            segment_size: match transmit.num_datagrams() {
                1 => None,
                _ => Some(transmit.segment_size()),
            },
            path_id,
        })
    }

    fn _established(&mut self, buf: &mut Vec<u8>) -> Option<Transmit> {
        debug_assert!(
            self.conn.state.is_established(),
            "discrepancy between transmit phase and connection state",
        );

        let max_size = self
            .conn
            .active_paths()
            .map(|(_, d)| d.current_mtu())
            .max()? as u64;

        // Use packet scheduler to select the best path for transmission
        let path_id = match self.schedule_path(max_size) {
            Some(path_id) => path_id,
            None => self.conn.paths.first().map(|(id, _)| id)?,
        };
        let epoch = Epoch::Data;

        let has_available_path = self
            .conn
            .active_paths()
            .any(|(_, d)| d.path_status.effective_status() == PathStatusType::Available);

        let mut transmit = TransmitBuf::new(
            buf,
            self.max_datagrams,
            self.conn.path_data(path_id).current_mtu().into(),
        );

        if let Some(challenge) =
            self.conn
                .send_prev_path_challenge(self.now, &mut transmit, path_id)
        {
            return Some(challenge);
        }

        self.check_ack_frequency();

        // Whether only ACKs were sent in this transmit operation
        let mut only_sent_ack = true;

        // Whether congestion control stopped the next packet from being sent. Further
        // packets could still be built, as e.g. tail-loss probes are not congestion
        // limited.
        let mut congestion_blocked = false;

        // The packet number of the last built packet
        let mut last_packet_number = None;

        // Check if there is at least one active CID to use for sending
        // TODO(@bastienvty): if fails, try another path
        let rem_cid = self.active_remote_cid(path_id)?;

        'packet: {
            // Is the path backup when available paths exist?
            let is_backup = has_available_path
                && self.conn.path_data(path_id).path_status.effective_status()
                    == PathStatusType::Backup;

            let max_packet_size = if transmit.datagram_remaining_mut() > 0 {
                tracing::warn!("1-RTT packet transmission should not coalesce packets");
                break 'packet;
            } else {
                transmit.segment_size()
            };

            let can_send =
                self.conn
                    .space_can_send(self.now, epoch, path_id, max_packet_size, is_backup);
            let path_should_send = {
                let path_should_send = if is_backup {
                    can_send.path_exclusive
                } else {
                    !can_send.is_empty()
                };
                let needs_loss_probe = self.conn.spaces[epoch]
                    .ensure_pns(self.now, epoch, path_id, &mut self.conn.rng)
                    .loss_probes
                    > 0;
                self.conn.spaces[epoch].crypto.is_some() && path_should_send || needs_loss_probe
            };

            let send_blocked = if path_should_send {
                // Only check congestion control if a new datagram is needed
                self.conn
                    .path_congestion_check(epoch, path_id, &transmit, &can_send, self.now)
            } else {
                PathBlocked::No
            };
            if send_blocked != PathBlocked::No {
                trace!(?epoch, %path_id, ?send_blocked, "congestion blocked");
                congestion_blocked = true;
            }

            if !path_should_send || send_blocked != PathBlocked::No {
                // Nothing to do on this path
                if self.conn.spaces[epoch].crypto.is_some() {
                    trace!(?epoch, %path_id, "nothing to send");
                }
                break 'packet;
            }

            if self.start_new_datagram(epoch, path_id, &mut transmit) {
                break 'packet;
            }
            let mut pad_datagram = PadDatagram::No;

            //
            // From here on, we've determined that a packet will definitely be sent.
            //

            if let Some(ref mut prev) = self.conn.prev_crypto {
                prev.update_unacked = false;
            }

            let mut builder = PacketBuilder::new(
                self.now,
                epoch,
                path_id,
                rem_cid,
                &mut transmit,
                can_send.other,
                self.conn,
            )?;
            last_packet_number = Some(builder.exact_number);

            if self.conn.config.pad_to_mtu {
                pad_datagram |= PadDatagram::ToSegmentSize;
            }

            // Send an off-path PATH_RESPONSE. Prioritized over on-path data to ensure that
            // path validation can occur while the link is saturated.
            if builder.buf.num_datagrams() == 1 {
                let path_data = self.conn.path_data_mut(path_id);
                let local = path_data.addresses.local;
                if let Some((token, remote)) = path_data
                    .path_responses
                    .pop_off_path(path_data.addresses.remote)
                {
                    // TODO(flub): We need to use the right CID!  We shouldn't use the same
                    //    CID as the current active one for the path.  Though see also
                    //    https://github.com/quinn-rs/quinn/issues/2184
                    trace!("PATH_RESPONSE {:08x} (off-path)", token);
                    builder.frame_space_mut().write(FrameType::PATH_RESPONSE);
                    builder.frame_space_mut().write(token);
                    self.conn.stats.frame_tx.path_response += 1;
                    builder.pad_to(MIN_INITIAL_SIZE);
                    builder.finish_and_track(
                        self.now,
                        self.conn,
                        SentFrames {
                            non_retransmits: true,
                            ..SentFrames::default()
                        },
                        PadDatagram::ToMinMtu,
                    );
                    self.conn.stats.udp_tx.on_sent(1, transmit.len());
                    return Some(Transmit {
                        source: local,
                        destination: remote,
                        dscp: self.conn.dscp,
                        ecn: None,
                        size: buf.len(),
                        segment_size: None,
                        path_id,
                    });
                }
            }

            let sent_frames = self.populate_packet(
                epoch,
                path_id,
                is_backup,
                &mut builder,
                can_send,
                &mut pad_datagram,
            );
            only_sent_ack = only_sent_ack && sent_frames.is_ack_only(&self.conn.streams);

            // We cannot coalesce 1-RTT packets together, we can however fill a packet with frames
            // up to its maximum size. If we need a new datagram for the next packet, this means that
            // we need to finish the current packet with/without padding.
            match self.finish_packet(false, pad_datagram, builder, sent_frames) {
                PacketResult::Done => {}
                PacketResult::Clip => transmit.clip_datagram_size(),
                PacketResult::Truncated => break 'packet,
            }
        }

        self.finalize_transmit(
            path_id,
            last_packet_number,
            only_sent_ack,
            congestion_blocked,
            &transmit,
        );

        // Send MTU probe if necessary
        if transmit.is_empty() {
            let Some(pns) = self.conn.spaces[epoch].pns(path_id) else {
                return None;
            };

            let next_pn = pns.peek();
            let probe_size = self
                .conn
                .path_data_mut(path_id)
                .mtud
                .poll_transmit(self.now, next_pn)?;

            // We are definitely sending a DPLPMTUD probe.
            debug_assert_eq!(transmit.num_datagrams(), 0);
            transmit.start_new_datagram_with_size(probe_size as usize);

            let mut builder = PacketBuilder::new(
                self.now,
                epoch,
                path_id,
                rem_cid,
                &mut transmit,
                true,
                self.conn,
            )?;

            // We implement MTU probes as ping packets padded up to the probe size
            trace!(?probe_size, "writing MTUD probe via PING");
            builder.frame_space_mut().write(FrameType::PING);
            self.conn.stats.frame_tx.ping += 1;

            // If supported by the peer, we want no delays to the probe's ACK
            if self.conn.peer_supports_ack_frequency() {
                trace!("IMMEDIATE_ACK");
                builder.frame_space_mut().write(FrameType::IMMEDIATE_ACK);
                self.conn.stats.frame_tx.immediate_ack += 1;
            }

            builder.finish_and_track(
                self.now,
                self.conn,
                SentFrames {
                    non_retransmits: true,
                    ..Default::default()
                },
                PadDatagram::ToSize(probe_size),
            );

            self.conn
                .stats
                .paths
                .entry(path_id)
                .or_default()
                .sent_plpmtud_probes += 1;
        }

        self.conn
            .stats
            .udp_tx
            .on_sent(transmit.num_datagrams() as u64, transmit.len());
        let dscp = self.conn.dscp;
        let path_data = self.conn.path_data_mut(path_id);
        let destination = path_data.addresses.remote;
        trace!(
            segment_size = transmit.segment_size(),
            last_datagram_len = transmit.len() % transmit.segment_size(),
            ?destination,
            "sending {} bytes in {} datagrams",
            transmit.len(),
            transmit.num_datagrams()
        );
        path_data.total_sent = path_data.total_sent.saturating_add(transmit.len() as u64);

        Some(Transmit {
            source: path_data.addresses.local,
            destination,
            dscp,
            ecn: path_data.sending_ecn.then_some(EcnCodepoint::Ect0),
            size: transmit.len(),
            segment_size: match transmit.num_datagrams() {
                1 => None,
                _ => Some(transmit.segment_size()),
            },
            path_id,
        })
    }

    fn closing(&mut self, buf: &mut Vec<u8>) -> Option<Transmit> {
        match self.conn.state {
            State::Drained => {
                self.conn.app_limited = true;
                return None;
            }
            State::Draining | State::Closed(_) => {
                if !self.conn.close {
                    self.conn.app_limited = true;
                    return None;
                }
            }
            // should never happen as we should be in a closing phase
            _ => unreachable!("tried to poll closing packets when the connection wasn't closing"),
        }

        // TODO(@bastienvty): send on the fastest path
        let path_id = self.conn.paths.first().map(|(id, _)| id)?;
        let rem_cid = self.active_remote_cid(path_id)?;

        let mut transmit = TransmitBuf::new(
            buf,
            self.max_datagrams,
            self.conn.path_data(path_id).current_mtu().into(),
        );

        // Only anti-amplification matters for close
        // TODO(@bastienvty): consider multiple paths if blocked on one
        if self.conn.side.is_server() && self.conn.path_data(path_id).anti_amplification_blocked(1)
        {
            return None;
        }

        transmit.start_new_datagram();
        let mut pad_datagram = PadDatagram::No;

        // We coalesce every close packet but we do not handle more than one UDP datagram for GSO, because even
        // in the worst possible case scenario (where we send a CONNECTION_CLOSE in Initial, Handshake and 1-RTT),
        // we will only send 3 packets, which is well below typical MTU sizes. Even with potential ACK frames.
        for epoch in Epoch::iter() {
            if self.conn.spaces[epoch].crypto.is_none() {
                continue;
            }

            // Check if we can coalesce another packet
            if transmit.datagram_start_offset() < transmit.len() {
                debug_assert!(transmit.datagram_remaining_mut() >= MIN_PACKET_SPACE);
            }

            let mut builder = PacketBuilder::new(
                self.now,
                epoch,
                path_id,
                rem_cid,
                &mut transmit,
                false, // not ack eliciting
                self.conn,
            )?;

            if epoch == Epoch::Initial && self.conn.side.is_client() {
                pad_datagram = PadDatagram::ToMinMtu;
            } else if epoch == Epoch::Data && self.conn.config.pad_to_mtu {
                pad_datagram |= PadDatagram::ToSegmentSize;
            }

            // Encode ACKs before the ConnectionClose message, to give the receiver
            // a better approximate on what data has been processed. This is
            // especially important with ack delay, since the peer might not
            // have gotten any other ACK for the data earlier on.
            for path_id in self.conn.spaces[epoch]
                .pns
                .iter()
                .filter(|(_, pns)| !pns.pending_acks.ranges().is_empty())
                .map(|(&path_id, _)| path_id)
                .collect::<Vec<_>>()
            {
                self.conn.populate_acks(
                    self.now,
                    path_id,
                    &mut SentFrames::default(),
                    epoch,
                    #[cfg(feature = "recv-ts")]
                    builder.short_header,
                    &mut builder.frame_space_mut(),
                );
            }

            // Since there only 64 ACK frames there will always be enough space
            // to encode the ConnectionClose frame too. However we still have the
            // check here to prevent crashes if something changes.
            debug_assert!(
                builder.frame_space_remaining() > ConnectionClose::SIZE_BOUND,
                "ACKs should leave space for ConnectionClose"
            );
            if ConnectionClose::SIZE_BOUND < builder.frame_space_remaining() {
                let max_frame_size = builder.frame_space_remaining();
                match self.conn.state {
                    State::Closed(state::Closed { ref reason }) => {
                        if epoch == Epoch::Data || reason.is_transport_layer() {
                            reason.encode(&mut builder.frame_space_mut(), max_frame_size)
                        } else {
                            // If the reason is an application error but we are in Initial or Handshake
                            // epoch (which cannot carry application-layer frames), we encode a generic
                            // CONNECTION_CLOSE frame with APPLICATION_ERROR error code and no reason.
                            ConnectionClose {
                                error_code: TransportErrorCode::APPLICATION_ERROR,
                                frame_type: None,
                                reason: Bytes::new(),
                            }
                            .encode(&mut builder.frame_space_mut(), max_frame_size)
                        }
                    }
                    State::Draining => ConnectionClose {
                        error_code: TransportErrorCode::NO_ERROR,
                        frame_type: None,
                        reason: Bytes::new(),
                    }
                    .encode(&mut builder.frame_space_mut(), max_frame_size),
                    _ => unreachable!(
                        "tried to make a close packet when the connection wasn't closed"
                    ),
                }
            }

            // Finalize the connection if this is the last packet in the highest epoch
            // If it's a Short Header packet, it will be for sure the highest epoch. No need to check.
            if epoch == self.conn.highest_epoch {
                // Don't send another close packet
                self.conn.close = false;
                builder.finish_and_track(self.now, self.conn, SentFrames::default(), pad_datagram);
                // `CONNECTION_CLOSE` is the final packet
                break;
            } else {
                // Send a close frame in every possible space for robustness, per RFC9000
                // "Immediate Close during the Handshake". Don't bother trying to send anything
                // else.
                builder.finish_and_track(
                    self.now,
                    self.conn,
                    SentFrames::default(),
                    PadDatagram::No,
                );
            }
        }

        if transmit.is_empty() {
            return None;
        }

        trace!("sending CONNECTION_CLOSE ({} bytes)", transmit.len());
        self.conn.stats.udp_tx.on_sent(1, transmit.len());

        let dscp = self.conn.dscp;
        let path_data = self.conn.path_data_mut(path_id);
        path_data.total_sent = path_data.total_sent.saturating_add(transmit.len() as u64);

        Some(Transmit {
            source: path_data.addresses.local,
            destination: path_data.addresses.remote,
            dscp,
            ecn: path_data.sending_ecn.then_some(EcnCodepoint::Ect0),
            size: transmit.len(),
            segment_size: None,
            path_id,
        })
    }

    /// Retrieves the active remote CID for the given path, or closes the path if exhausted
    fn active_remote_cid(&mut self, path_id: PathId) -> Option<ConnectionId> {
        if let Some(rem_cid) = self.conn.rem_cids.get(&path_id).map(CidQueue::active) {
            return Some(rem_cid);
        }

        // No active CID available
        if self.conn.abandoned_paths.contains(&path_id) {
            trace!(?path_id, "remote CIDs retired for abandoned path");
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
            self.conn.spaces[Epoch::Data]
                .pending
                .path_cids_blocked
                .insert(path_id);
        }
        None
    }

    /// Starts a new datagram, handling loss probes by clamping to min MTU.
    ///
    /// Returns `true` if max datagrams limit was reached, `false` otherwise.
    fn start_new_datagram(&mut self, epoch: Epoch, path_id: PathId, buf: &mut TransmitBuf) -> bool {
        if buf.num_datagrams() >= buf.max_datagrams().get() {
            return true;
        }

        match self.conn.spaces[epoch].pns(path_id).unwrap().loss_probes {
            0 => buf.start_new_datagram(),
            _ => {
                // We need something to send for a tail-loss probe.
                let request_immediate_ack =
                    epoch == Epoch::Data && self.conn.peer_supports_ack_frequency();
                self.conn.spaces[epoch].maybe_queue_probe(
                    path_id,
                    request_immediate_ack,
                    &self.conn.streams,
                );

                self.conn.spaces[epoch]
                    .pns_mut(path_id)
                    .unwrap()
                    .loss_probes -= 1;

                // Clamp the datagram to at most the minimum MTU to ensure that loss
                // probes can get through and enable recovery even if the path MTU
                // has shrank unexpectedly.
                buf.start_new_datagram_with_size(std::cmp::min(
                    usize::from(INITIAL_MTU),
                    buf.segment_size(),
                ));
            }
        }
        trace!(count = buf.num_datagrams(), "new datagram started");
        false
    }

    /// Populates a packet with frames and tracks ACKs sent.
    ///
    /// Returns the frames that will be sent in the packet.
    fn populate_packet(
        &mut self,
        epoch: Epoch,
        path_id: PathId,
        is_backup: bool,
        builder: &mut PacketBuilder,
        can_send: SendableFrames,
        pad_datagram: &mut PadDatagram,
    ) -> SentFrames {
        let sent_frames = self.conn.populate_packet(
            self.now,
            epoch,
            path_id,
            is_backup,
            builder.exact_number,
            #[cfg(feature = "recv-ts")]
            builder.short_header,
            &mut builder.frame_space_mut(),
        );

        // ACK-only packets should only be sent when explicitly allowed. If we write them due to
        // any other reason, there is a bug which leads to one component announcing write
        // readiness while not writing any data. This degrades performance. The condition is
        // only checked if the full MTU is available and when potentially large fixed-size
        // frames aren't queued, so that lack of space in the datagram isn't the reason for just
        // writing ACKs.
        debug_assert!(
            !(sent_frames.is_ack_only(&self.conn.streams)
                && !can_send.acks
                && can_send.other
                && can_send.path_exclusive
                && builder.buf.segment_size()
                    == self.conn.path_data(path_id).current_mtu() as usize
                && self.conn.datagrams.outgoing.is_empty()),
            "SendableFrames was {can_send:?}, but only ACKs have been written"
        );

        if sent_frames.requires_padding {
            *pad_datagram |= PadDatagram::ToMinMtu;
        }

        for (path_id, _) in sent_frames.largest_acked.iter() {
            self.conn.spaces[epoch]
                .pns_mut(*path_id)
                .unwrap()
                .pending_acks
                .acks_sent();
            self.conn.timers.stop(Timer::MaxAckDelay(*path_id));
        }

        sent_frames
    }

    /// Queues an ACK_FREQUENCY frame if the peer supports it and RTT warrants update.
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
            self.conn.spaces[Epoch::Data].pending.ack_frequency = self
                .conn
                .ack_frequency
                .should_send_ack_frequency(rtt, config, &self.conn.peer_params)
                && self.conn.highest_epoch == Epoch::Data
                && self.conn.peer_supports_ack_frequency();
        }
    }

    /// Finishes a packet with appropriate padding and GSO handling.
    ///
    /// Returns whether the datagram is done, clipped, or truncated.
    fn finish_packet(
        &mut self,
        coalesce: bool,
        pad_datagram: PadDatagram,
        builder: PacketBuilder,
        sent: SentFrames,
    ) -> PacketResult {
        if coalesce {
            // We can append/coalesce the next packet into the current
            // datagram. Finish the current packet without adding extra padding.
            builder.finish_and_track(self.now, self.conn, sent, PadDatagram::No);
            return PacketResult::Done;
        }

        let first_datagram = builder.buf.num_datagrams() == 1;

        // We need a new datagram for the next packet. Finish the current packet
        // with padding.
        if !first_datagram && matches!(pad_datagram, PadDatagram::No) {
            // If too many padding bytes would be required to continue the
            // GSO batch after this packet, end the GSO batch here. Ensures
            // that fixed-size frames with heterogeneous sizes
            // (e.g. application datagrams) won't inadvertently waste large
            // amounts of bandwidth. The exact threshold is a bit arbitrary
            // and might benefit from further tuning, though there's no
            // universally optimal value.
            const MAX_PADDING: usize = 32;
            if builder.buf.datagram_remaining_mut() > builder.predict_packet_end() + MAX_PADDING {
                trace!(
                    "GSO truncated by demand for {} padding bytes",
                    builder.buf.datagram_remaining_mut() - builder.predict_packet_end()
                );
                builder.finish_and_track(self.now, self.conn, sent, PadDatagram::No);
                return PacketResult::Truncated;
            }

            // Pad the current datagram to GSO segment size so it can be
            // included in the GSO batch.
            builder.finish_and_track(self.now, self.conn, sent, PadDatagram::ToSegmentSize);
        } else {
            builder.finish_and_track(self.now, self.conn, sent, pad_datagram);
        }

        // For the first datagram, the datagram size should be clipped
        // to the actual packet size
        if first_datagram {
            PacketResult::Clip
        } else {
            PacketResult::Done
        }
    }

    /// Updates the congestion controller after sending and marks app-limited if needed
    fn finalize_transmit(
        &mut self,
        path_id: PathId,
        last_packet_number: Option<u64>,
        only_sent_ack: bool,
        congestion_blocked: bool,
        buf: &TransmitBuf<'_>,
    ) {
        // Update congestion controller
        if let Some(last_packet_number) = last_packet_number {
            if let Some(path_data) = self
                .conn
                .paths
                .get_mut(path_id)
                .and_then(|p| p.data.active_mut())
            {
                path_data
                    .congestion
                    .on_sent(self.now, buf.len() as u64, last_packet_number);

                self.conn.config.qlog_sink.emit_recovery_metrics(
                    path_data.pto_count,
                    path_data,
                    self.now,
                    self.conn.orig_rem_cid,
                );
            }
        }

        // Mark app-limited if we only sent ACKs or nothing
        self.conn.app_limited = (only_sent_ack || buf.is_empty()) && !congestion_blocked;
        if self.conn.app_limited {
            if let Some(pns) = self.conn.spaces[Epoch::Data].pns(path_id) {
                if let Some(number) = pns.largest_acked_packet {
                    self.conn
                        .path_data_mut(path_id)
                        .rate_sampler
                        .on_app_limited(number);
                }
            }
        }
    }

    /// Produces the next `Transmit` if available
    pub fn poll_transmit(&mut self, buf: &mut Vec<u8>) -> Option<Transmit> {
        if self.done {
            return None;
        }

        let result = match self.phase {
            TransmitPhase::Handshake => self.handshake(buf),
            TransmitPhase::Established => self.established_with_gso(buf),
            TransmitPhase::Closing => self.closing(buf),
        };

        if result.is_none() {
            self.done = true;
        }

        result
    }
}

/// State machine for transmission phases
///
/// Controls which code path is taken during packet transmission,
/// enabling optimizations for post-handshake connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TransmitPhase {
    /// During handshake: uses epoch loop, supports coalescing, handles Initial padding
    Handshake,
    /// Post-handshake: only Epoch::Data, no coalescing, multipath enabled
    Established,
    /// Connection closing: send CONNECTION_CLOSE in appropriate epochs
    Closing,
}

/// Result of finishing a packet in [`Transmitter::finish_packet`]
enum PacketResult {
    /// Packet finished, continue transmission loop
    Done,
    /// First datagram finished, segment size must be clipped before continuing
    Clip,
    /// GSO batch truncated due to excessive padding, break loop
    Truncated,
}
