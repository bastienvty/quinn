use std::num::NonZeroUsize;

use bytes::{BufMut, Bytes};
use rand::Rng;
use tracing::{debug, trace, trace_span};

use super::{SentFrames, TransmitBuf};
#[cfg(test)]
use crate::frame::StreamMetaVec;
use crate::{
    ConnectionId, FrameStats, INITIAL_MTU, Instant, MIN_INITIAL_SIZE, TransportError,
    TransportErrorCode,
    coding::Encodable,
    connection::{
        Connection, ConnectionSide, MIN_PACKET_SPACE, PathId,
        spaces::{Retransmits, SentPacket},
    },
    frame::{ConnectionClose, EncodableFrame, MaybeFrame},
    packet::{Epoch, FIXED_BIT, Header, InitialHeader, LongType, PacketNumber, PartialEncode},
};

/// Stateful builder for a GSO batch of QUIC datagrams.
///
/// A single [`DatagramBuilder`] drives one call to [`Transmitter::poll_transmit`]: it
/// accumulates packets into datagrams, handles GSO segment sizing, and tracks
/// cross-packet state such as padding requirements and whether coalescing is still
/// permitted.
pub(super) struct DatagramBuilder<'a> {
    /// The buffer into which datagrams are built
    pub(super) buf: TransmitBuf<'a>,
    /// Accumulated padding requirement for the current datagram
    pub(super) pad: PadDatagram,
    /// Whether coalescing more packets into the current datagram is allowed
    pub(super) coalesce_allowed: bool,
    /// Whether only ACK frames have been sent across all packets so far
    pub(super) only_acks: bool,
    /// Whether congestion control stopped the next packet from being sent. Further
    /// packets could still be built, as e.g. tail-loss probes are not congestion
    /// limited.
    pub(super) congestion_blocked: bool,
    /// The packet number of the last finished packet
    pub(super) last_packet_number: Option<u64>,
}

impl<'a> DatagramBuilder<'a> {
    pub(super) fn new(
        buf: &'a mut Vec<u8>,
        coalesce_allowed: bool,
        max_datagrams: NonZeroUsize,
        mtu: usize,
    ) -> Self {
        let buf = TransmitBuf::new(buf, max_datagrams, mtu);
        Self {
            buf,
            pad: PadDatagram::No,
            coalesce_allowed,
            only_acks: true,
            congestion_blocked: false,
            last_packet_number: None,
        }
    }

    /// Start a new datagram in the GSO batch
    ///
    /// When `kind` is [`DatagramKind::LossProbe`], the datagram size is clamped
    /// to `min(INITIAL_MTU, segment_size)` so loss probes can get through even
    /// if the path MTU has shrunk.
    pub(super) fn start_new_datagram(&mut self, kind: DatagramKind) {
        debug_assert!(
            matches!(self.pad, PadDatagram::No),
            "pad state leaked from previous datagram",
        );
        match kind {
            DatagramKind::Normal => self.buf.start_new_datagram(),
            DatagramKind::LossProbe => self.buf.start_new_datagram_with_size(std::cmp::min(
                usize::from(INITIAL_MTU),
                self.buf.segment_size(),
            )),
            DatagramKind::Probe(size) => self.buf.start_new_datagram_with_size(size as usize),
        }
    }

    /// The maximum packet size for the current or next datagram
    ///
    /// Returns `None` if the current datagram still has space but coalescing is
    /// not allowed (i.e. the caller should finish the current datagram first).
    pub(super) fn max_packet_size(&self) -> Option<usize> {
        match self.buf.remaining_mut() {
            0 => Some(self.buf.segment_size()),
            remaining if self.coalesce_allowed => Some(remaining),
            _ => None,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.buf.len()
    }

    pub(super) fn segment_size(&self) -> usize {
        self.buf.segment_size()
    }

    pub(super) fn datagram_start_offset(&self) -> usize {
        self.buf.datagram_start_offset()
    }

    pub(super) fn num_datagrams(&self) -> usize {
        self.buf.num_datagrams()
    }

    pub(super) fn clip_segment_size(&mut self) {
        self.buf.clip_segment_size();
    }

    pub(super) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Whether there is remaining space in the current datagram
    pub(super) fn has_space(&self) -> bool {
        self.buf.remaining_mut() > 0
    }

    pub(super) fn limit_reached(&self) -> bool {
        self.buf.num_datagrams() >= self.buf.max_datagrams().get()
    }

    /// Assert that coalesced packets have enough space
    pub(super) fn debug_assert_coalesce_space(&self) {
        if self.buf.datagram_start_offset() < self.buf.len() {
            debug_assert!(self.buf.remaining_mut() >= MIN_PACKET_SPACE);
        }
    }

    /// Accumulate epoch-specific padding requirements before starting a packet.
    pub(super) fn epoch_pad(&mut self, epoch: Epoch, ack_eliciting: bool, conn: &Connection) {
        match epoch {
            Epoch::Initial if conn.side.is_client() || ack_eliciting => {
                self.pad |= PadDatagram::ToMinMtu;
            }
            Epoch::Data if conn.config.pad_to_mtu => {
                self.pad |= PadDatagram::ToSegmentSize;
            }
            _ => {}
        }
    }
}

pub(super) enum DatagramKind {
    Normal,
    LossProbe,
    Probe(u16),
}

/// QUIC packet builder
///
/// This allows building QUIC packets: it takes care of writing the header, allows writing
/// frames and on [`PacketBuilder::finish`] (or [`PacketBuilder::finish_and_track`]) it
/// encrypts the packet so it is ready to be sent on the wire.
///
/// The builder manages the write buffer into which the packet is written, and directly
/// implements [`BufMut`] to write frames into the packet.
pub(in crate::connection) struct PacketBuilder<'a, 'b> {
    buf: &'a mut TransmitBuf<'b>,
    epoch: Epoch,
    path_id: PathId,
    partial_encode: PartialEncode,
    ack_eliciting: bool,
    pub(super) exact_number: u64,
    pub(super) short_header: bool,
    /// Smallest absolute position in the associated buffer that must be occupied by this packet's
    /// frames
    min_size: usize,
    tag_len: usize,
    _span: tracing::span::EnteredSpan,
    sent_frames: SentFrames,
    /// Diagnostic: bytes accounted for by [`Self::write_frame`] / [`Self::put_slice`] /
    /// explicit padding inside this packet. Excludes the header (already on the buffer when the
    /// builder is constructed) and the AEAD tag (added during [`Self::finish`]).
    ///
    /// At [`Self::finish`] this must equal `buf.len() - (encode_start + header_len)` after the
    /// pad-to-min_size step. A divergence means `buf.len()` grew without going through one of
    /// the tracked write paths — i.e. the encrypted packet contains stale buffer memory.
    accounted_payload_bytes: usize,
} // TODO(@bastienvty): add logic with qlog when rebase to upstream

impl<'a, 'b> PacketBuilder<'a, 'b> {
    /// Write a new packet header to `buffer` and determine the packet's properties
    ///
    /// Marks the connection drained and returns `None` if the confidentiality limit would be
    /// violated.
    pub(super) fn new(
        now: Instant,
        epoch: Epoch,
        path_id: PathId,
        dst_cid: ConnectionId,
        buf: &'a mut TransmitBuf<'b>,
        ack_eliciting: bool,
        conn: &mut Connection,
    ) -> Option<Self>
    where
        'b: 'a,
    {
        let version = conn.version;
        // Initiate key update if we're approaching the confidentiality limit
        let sent_with_keys = conn.spaces[epoch].sent_with_keys;
        if epoch == Epoch::Data {
            if sent_with_keys >= conn.key_phase_size {
                debug!("routine key update due to phase exhaustion");
                conn.force_key_update();
            }
        } else {
            let confidentiality_limit = conn.spaces[epoch]
                .crypto
                .as_ref()
                .map_or_else(
                    || &conn.zero_rtt_crypto.as_ref().unwrap().packet,
                    |keys| &keys.packet.local,
                )
                .confidentiality_limit();
            if sent_with_keys.saturating_add(1) == confidentiality_limit {
                // We still have time to attempt a graceful close
                conn.close_inner(
                    now,
                    ConnectionClose {
                        error_code: TransportErrorCode::AEAD_LIMIT_REACHED,
                        frame_type: MaybeFrame::None,
                        reason: Bytes::from_static(b"confidentiality limit reached"),
                    },
                    true,
                )
            } else if sent_with_keys > confidentiality_limit {
                // Confidentiality limited violated and there's nothing we can do
                conn.kill(
                    TransportError::AEAD_LIMIT_REACHED("confidentiality limit reached").into(),
                );
                return None;
            }
        }

        let space = &mut conn.spaces[epoch];
        space.sent_with_keys += 1;
        let pns = conn.paths.get_mut(path_id)?.pns_mut(epoch);
        let exact_number = match epoch {
            Epoch::Data => pns.allocate(&mut conn.rng),
            _ => pns.get_tx_number(),
        };

        let span = trace_span!("send", space = ?epoch, %path_id, pn = exact_number).entered();

        let number = PacketNumber::new(exact_number, pns.largest_acked_packet.unwrap_or(0));
        let header = match epoch {
            Epoch::Data if space.crypto.is_some() => Header::Short {
                dst_cid,
                number,
                spin: if conn.spin_enabled {
                    conn.spin
                } else {
                    conn.rng.random()
                },
                key_phase: conn.key_phase,
            },
            Epoch::Data => Header::Long {
                ty: LongType::ZeroRtt,
                src_cid: conn.handshake_cid,
                dst_cid,
                number,
                version,
            },
            Epoch::Handshake => Header::Long {
                ty: LongType::Handshake,
                src_cid: conn.handshake_cid,
                dst_cid,
                number,
                version,
            },
            Epoch::Initial => Header::Initial(InitialHeader {
                src_cid: conn.handshake_cid,
                dst_cid,
                token: match &conn.side {
                    ConnectionSide::Client { token, .. } => token.clone(),
                    ConnectionSide::Server { .. } => Bytes::new(),
                },
                number,
                version,
            }),
        };
        let partial_encode = header.encode(buf);
        if conn.peer_params.grease_quic_bit && conn.rng.random() {
            buf.as_mut_slice()[partial_encode.start] ^= FIXED_BIT;
        }

        let (sample_size, tag_len) = if let Some(ref crypto) = space.crypto {
            (
                crypto.header.local.sample_size(),
                crypto.packet.local.tag_len(),
            )
        } else if epoch == Epoch::Data {
            let zero_rtt = conn.zero_rtt_crypto.as_ref().unwrap();
            (zero_rtt.header.sample_size(), zero_rtt.packet.tag_len())
        } else {
            unreachable!();
        };

        // Each packet must be large enough for header protection sampling, i.e. the combined
        // lengths of the encoded packet number and protected payload must be at least 4 bytes
        // longer than the sample required for header protection. Further, each packet should be at
        // least tag_len + 6 bytes larger than the destination CID on incoming packets so that the
        // peer may send stateless resets that are indistinguishable from regular traffic.

        // pn_len + payload_len + tag_len >= sample_size + 4
        // payload_len >= sample_size + 4 - pn_len - tag_len
        let min_size = Ord::max(
            buf.len() + (sample_size + 4).saturating_sub(number.len() + tag_len),
            partial_encode.start + dst_cid.len() + 6,
        );
        let max_size = buf.datagram_max_offset() - tag_len;
        debug_assert!(max_size >= min_size);

        Some(Self {
            buf,
            epoch,
            path_id,
            partial_encode,
            exact_number,
            short_header: header.is_short(),
            min_size,
            tag_len,
            ack_eliciting,
            _span: span,
            sent_frames: SentFrames::default(),
            accounted_payload_bytes: 0,
        })
    }

    /// Append the minimum amount of padding to the packet such that, after encryption, the
    /// enclosing datagram will occupy at least `min_size` bytes
    pub(super) fn pad_to(&mut self, min_size: u16) {
        // The datagram might already have a larger minimum size than the caller is requesting, if
        // e.g. we're coalescing packets and have populated more than `min_size` bytes with packets
        // already.
        self.min_size = Ord::max(
            self.min_size,
            self.buf.datagram_start_offset() + (min_size as usize) - self.tag_len,
        );
    }

    /// Writes a frame into the underlying buffer.
    ///
    /// It will also:
    /// - Track the frame so that it's registered with the path once [`Self::finish_and_track`] is
    ///   called.
    /// - Register the sent frame with the given [`FrameStats`].
    /// - If the qlog feature is enabled, register the frame.
    /// - Log the frame.
    pub(in crate::connection) fn write_frame<'c>(
        &mut self,
        frame: impl Into<EncodableFrame<'c>>,
        stats: &mut FrameStats,
    ) {
        self.write_frame_with_log_msg(frame, stats, None);
    }

    /// Writes a frame into the underlying buffer.
    ///
    /// It will also:
    /// - Track the frame so that it's registered with the path once [`Self::finish_and_track`] is
    ///   called.
    /// - Register the sent frame with the given [`FrameStats`].
    /// - If the qlog feature is enabled, register the frame.
    /// - Log the frame. If a `msg` is given, this will be added to the log.
    pub(in crate::connection) fn write_frame_with_log_msg<'c>(
        &mut self,
        frame: impl Into<EncodableFrame<'c>>,
        stats: &mut FrameStats,
        msg: Option<&'static str>,
    ) {
        let frame = frame.into();
        let len_before = self.buf.len();
        frame.encode(&mut self.frame_space_mut());
        let written = self.buf.len() - len_before;
        self.accounted_payload_bytes += written;
        stats.record(frame.get_type());
        match msg {
            Some(msg) => trace!(%frame, msg),
            None => trace!(%frame),
        }
        self.sent_frames.record_sent_frame(frame);
    }

    /// Returns a writable buffer limited to the remaining frame space
    ///
    /// The [`BufMut::remaining_mut`] call on the returned buffer indicates the amount of
    /// space available to write QUIC frames into.
    // In rust 1.82 we can use `-> impl BufMut + use<'_, 'a, 'b>`
    pub(super) fn frame_space_mut(&mut self) -> bytes::buf::Limit<&mut TransmitBuf<'b>> {
        self.buf.limit(self.frame_space_remaining())
    }

    pub(super) fn segment_size(&self) -> usize {
        self.buf.segment_size()
    }

    pub(super) fn sent_frames(&self) -> &SentFrames {
        &self.sent_frames
    }

    /// Finish the current packet: encrypt and track in connection state
    #[hotpath::measure]
    pub(super) fn finish_and_track(
        mut self,
        now: Instant,
        conn: &mut Connection,
        pad_datagram: PadDatagram,
    ) {
        match pad_datagram {
            PadDatagram::No => (),
            PadDatagram::ToSize(size) => self.pad_to(size),
            PadDatagram::ToSegmentSize => self.pad_to(self.buf.segment_size() as u16),
            PadDatagram::ToMinMtu => self.pad_to(MIN_INITIAL_SIZE),
        }

        let ack_eliciting = self.ack_eliciting;
        let exact_number = self.exact_number;
        let epoch = self.epoch;
        let path_id = self.path_id;
        let (size, padded, sent) = self.finish(conn, now);

        let size = match padded || ack_eliciting {
            true => size as u16,
            false => 0,
        };

        let path = conn
            .paths
            .get_mut(path_id)
            .expect("packet built for non-existent path");
        path.stats.sent_packets += 1;
        path.stats.sent_bytes += size as u64;

        let (data, pns) = path.data_and_pns_mut(epoch);
        let data = data.expect("packet built for non-active path");
        let in_flight = data.in_flight.bytes;
        let generation = data.generation();
        let rate_sampler_state = data
            .rate_sampler
            .new_packet_state(now, in_flight, size as u64);

        let packet = SentPacket {
            path_generation: generation,
            largest_acked: sent.largest_acked,
            time_sent: now,
            size,
            ack_eliciting,
            retransmits: sent.retransmits,
            stream_frames: sent.stream_frames,
            rate_sampler_state,
        };
        data.sent(exact_number, packet, pns);

        if size != 0 {
            if ack_eliciting {
                pns.time_of_last_ack_eliciting_packet = Some(now);
            }
            let rate_sampler = &data.rate_sampler;
            data.congestion
                .on_transmit(size, rate_sampler, exact_number);
        }

        conn.reset_keep_alive(now);
        if size != 0 {
            if ack_eliciting {
                if conn.permit_idle_reset {
                    conn.reset_idle_timeout(now, epoch);
                }
                conn.permit_idle_reset = false;
            }
            conn.set_loss_detection_timer(now, path_id);
        }
    }

    /// Finish the current packet: encrypt only, without tracking
    ///
    /// Used for packets that are not congestion-controlled (e.g. PATH_CHALLENGE
    /// to a previous path).
    pub(super) fn finish(mut self, conn: &mut Connection, now: Instant) -> (usize, bool, SentFrames) {
        debug_assert!(
            self.buf.len() <= self.buf.datagram_max_offset() - self.tag_len,
            "packet exceeds maximum size"
        );
        let pad = self.buf.len() < self.min_size;
        if pad {
            let padding = self.min_size - self.buf.len();
            trace!("PADDING * {}", padding);
            self.buf.put_bytes(0, padding);
            self.accounted_payload_bytes += padding;
        }
        // Diagnostic: every byte we are about to encrypt must have been written by a tracked
        // path (write_frame, put_slice, or the pad-to-min_size step above). If this fires, the
        // encrypted payload contains stale buffer memory.
        debug_assert_eq!(
            self.buf.len() - self.partial_encode.start - self.partial_encode.header_len,
            self.accounted_payload_bytes,
            "untracked bytes in packet plaintext: buf.len()={}, encode_start={}, header_len={}, \
             accounted={}; epoch={:?} path={} pn={}",
            self.buf.len(),
            self.partial_encode.start,
            self.partial_encode.header_len,
            self.accounted_payload_bytes,
            self.epoch,
            self.path_id,
            self.exact_number,
        );

        let space = &conn.spaces[self.epoch];
        let (header_crypto, packet_crypto) = if let Some(ref crypto) = space.crypto {
            (&*crypto.header.local, &*crypto.packet.local)
        } else if self.epoch == Epoch::Data {
            let zero_rtt = conn.zero_rtt_crypto.as_ref().unwrap();
            (&*zero_rtt.header, &*zero_rtt.packet)
        } else {
            unreachable!("tried to send {:?} packet without keys", self.epoch);
        };

        debug_assert_eq!(
            packet_crypto.tag_len(),
            self.tag_len,
            "Mismatching crypto tag len"
        );

        self.buf.put_bytes(0, packet_crypto.tag_len());
        let encode_start = self.partial_encode.start;
        let packet_buf = &mut self.buf.as_mut_slice()[encode_start..];
        self.partial_encode.finish(
            (conn.multipath_enabled() && self.epoch == Epoch::Data).then_some(self.path_id),
            packet_buf,
            header_crypto,
            Some((self.exact_number, packet_crypto)),
        );

        let packet_len = self.buf.len() - encode_start;
        trace!(size = %packet_len, short_header = %self.short_header, "wrote packet");
        conn.config.qlog_sink.emit_packet_sent(
            self.exact_number,
            packet_len,
            self.epoch,
            self.epoch == Epoch::Data && conn.spaces[Epoch::Data].crypto.is_none(),
            now,
            conn.orig_rem_cid,
        );

        (packet_len, pad, self.sent_frames)
    }

    /// The number of additional bytes the current packet would take up if it was finished now
    ///
    /// This will include any padding which is required to make the size large enough to be
    /// encrypted correctly.
    fn predict_packet_end(&self) -> usize {
        self.buf.len().max(self.min_size) + self.tag_len - self.buf.len()
    }

    /// Returns the remaining space in the packet that can be taken up by QUIC frames
    ///
    /// This leaves space in the datagram for the cryptographic tag that needs to be written
    /// when the packet is finished.
    pub(in crate::connection) fn frame_space_remaining(&self) -> usize {
        self.buf.remaining_mut().saturating_sub(self.tag_len)
    }

    pub(super) fn coalesce_headroom(&self) -> usize {
        self.buf
            .remaining_mut()
            .saturating_sub(self.predict_packet_end())
    }

    pub(super) fn gso_padding_exceeds(&self, padding: usize) -> bool {
        self.buf.remaining_mut() > self.predict_packet_end() + padding
    }

    pub(super) fn require_padding(&mut self) {
        self.sent_frames.requires_padding = true;
    }

    pub(in crate::connection) fn put_slice(&mut self, slice: &[u8]) {
        self.buf.put_slice(slice);
        self.accounted_payload_bytes += slice.len();
    }

    pub(super) fn retransmits_mut(&mut self) -> &mut Retransmits {
        self.sent_frames.retransmits_mut()
    }

    pub(super) fn first_datagram(&self) -> bool {
        self.buf.num_datagrams() == 1
    }

    #[cfg(test)]
    pub(in crate::connection) fn simple_data_buf(
        buf: &'a mut TransmitBuf<'b>,
        capacity: usize,
    ) -> Self
    where
        'b: 'a,
    {
        buf.start_new_datagram_with_size(capacity);
        Self {
            buf,
            epoch: Epoch::Data,
            path_id: PathId::INITIAL,
            partial_encode: PartialEncode::no_header(),
            ack_eliciting: true,
            exact_number: 0,
            short_header: false,
            min_size: 0,
            tag_len: 0,
            _span: trace_span!("test").entered(),
            sent_frames: SentFrames::default(),
            accounted_payload_bytes: 0,
        }
    }

    #[cfg(test)]
    pub(in crate::connection) fn stream_frames(&self) -> &StreamMetaVec {
        &self.sent_frames.stream_frames
    }
}

#[derive(Debug, Copy, Clone)]
pub(super) enum PadDatagram {
    /// Do not pad the datagram
    No,
    /// To a specific size
    ToSize(u16),
    /// Pad to the current MTU/segment size
    ///
    /// For the first datagram in a transmit the MTU is the same as the
    /// [`TransmitBuf::segment_size`].
    ToSegmentSize,
    /// Pad to [`MIN_INITIAL_SIZE`], the minimal QUIC MTU of 1200 bytes
    ToMinMtu,
}

impl std::ops::BitOrAssign for PadDatagram {
    fn bitor_assign(&mut self, rhs: Self) {
        *self = *self | rhs;
    }
}

impl std::ops::BitOr for PadDatagram {
    type Output = Self;

    /// Combine two padding requirements, picking the strictest.
    ///
    /// `ToSegmentSize` always wins over `ToMinMtu` because in QUIC the segment size
    /// (path MTU) is guaranteed to be >= 1200 bytes (`MIN_INITIAL_SIZE`):
    /// - The `min_mtu` config is clamped to `INITIAL_MTU` (1200).
    /// - After GSO segment-size clipping (`TransmitBuf::new_datagram_inner`),
    ///   `ToMinMtu` can only appear on the first datagram in a batch (Initial epoch),
    ///   where segment size still equals the original MTU.
    fn bitor(self, rhs: Self) -> Self::Output {
        match (self, rhs) {
            (Self::No, rhs) | (rhs, Self::No) => rhs,
            (Self::ToSegmentSize, _) | (_, Self::ToSegmentSize) => Self::ToSegmentSize,
            (Self::ToMinMtu, Self::ToSize(x)) | (Self::ToSize(x), Self::ToMinMtu) => {
                Self::ToSize(x.max(MIN_INITIAL_SIZE))
            }
            (Self::ToMinMtu, Self::ToMinMtu) => Self::ToMinMtu,
            (Self::ToSize(a), Self::ToSize(b)) => Self::ToSize(a.max(b)),
        }
    }
}
