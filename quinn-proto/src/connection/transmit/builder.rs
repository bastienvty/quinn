use std::num::NonZeroUsize;

use bytes::{BufMut, Bytes};
use rand::Rng;
use tracing::{debug, trace, trace_span};

use super::{SentFrames, TransmitBuf};
use crate::{
    ConnectionId, FrameStats, Instant, MIN_INITIAL_SIZE, TransportError, TransportErrorCode,
    coding::Encodable,
    connection::{
        Connection, ConnectionSide, PathId,
        spaces::{Retransmits, SentPacket},
    },
    frame::{self, Close, EncodableFrame, MaybeFrame},
    packet::{Epoch, FIXED_BIT, Header, InitialHeader, LongType, PacketNumber, PartialEncode},
};

pub(super) struct DatagramBuilder<'a> {
    buf: TransmitBuf<'a>,
    pad: PadDatagram,
    coalesce_allowed: bool,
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
        }
    }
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
    pub(super) buf: &'a mut TransmitBuf<'b>,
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
} // TODO(@bastienvty): add logic with qlog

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
        buffer: &'a mut TransmitBuf<'b>,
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
                    Close::Connection(frame::ConnectionClose {
                        error_code: TransportErrorCode::AEAD_LIMIT_REACHED,
                        frame_type: MaybeFrame::None,
                        reason: Bytes::from_static(b"confidentiality limit reached"),
                    }),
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
        let partial_encode = header.encode(buffer);
        if conn.peer_params.grease_quic_bit && conn.rng.random() {
            buffer.as_mut_slice()[partial_encode.start] ^= FIXED_BIT;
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
            buffer.len() + (sample_size + 4).saturating_sub(number.len() + tag_len),
            partial_encode.start + dst_cid.len() + 6,
        );
        let max_size = buffer.datagram_max_offset() - tag_len;
        debug_assert!(max_size >= min_size);

        Some(Self {
            buf: buffer,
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
        frame.encode(&mut self.frame_space_mut());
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

    pub(in crate::connection) fn sent_frames(&self) -> &SentFrames {
        &self.sent_frames
    }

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

        let Some((Some(data), pns)) = conn
            .paths
            .get_mut(path_id)
            .map(|p| p.data_and_pns_mut(epoch))
        else {
            unreachable!("packet built for non-existent path");
        };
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
        // safe: if here, the path must exist and have stats
        let stats = &mut conn.paths.get_mut(path_id).unwrap().stats;
        stats.sent_packets += 1;
        stats.sent_bytes += size as u64;
        conn.reset_keep_alive(now);

        if size != 0 {
            if ack_eliciting {
                conn.paths
                    .get_mut(path_id)
                    .unwrap() // safe if here
                    .pns_mut(epoch)
                    .time_of_last_ack_eliciting_packet = Some(now);
                if conn.permit_idle_reset {
                    conn.reset_idle_timeout(now, epoch);
                }
                conn.permit_idle_reset = false;
            }
            conn.set_loss_detection_timer(now, path_id);
            let path_data = conn.path_data_mut(path_id);
            let rate_sampler = &path_data.rate_sampler;
            path_data
                .congestion
                .on_transmit(size, rate_sampler, exact_number);
        }
    }

    /// Encrypt packet, returning the length of the packet and whether padding was added
    pub(super) fn finish(self, conn: &mut Connection, now: Instant) -> (usize, bool, SentFrames) {
        debug_assert!(
            self.buf.len() <= self.buf.datagram_max_offset() - self.tag_len,
            "packet exceeds maximum size"
        );
        let pad = self.buf.len() < self.min_size;
        if pad {
            let padding = self.min_size - self.buf.len();
            trace!("PADDING * {}", padding);
            self.buf.put_bytes(0, padding);
        }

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
    pub(super) fn predict_packet_end(&self) -> usize {
        self.buf.len().max(self.min_size) + self.tag_len - self.buf.len()
    }

    /// Returns the remaining space in the packet that can be taken up by QUIC frames
    ///
    /// This leaves space in the datagram for the cryptographic tag that needs to be written
    /// when the packet is finished.
    pub(in crate::connection) fn frame_space_remaining(&self) -> usize {
        self.buf.remaining_mut().saturating_sub(self.tag_len)
    }

    pub(crate) fn require_padding(&mut self) {
        self.sent_frames.requires_padding = true;
    }

    pub(crate) fn put_slice(&mut self, slice: &[u8]) {
        self.buf.put_slice(slice);
    }

    pub(crate) fn retransmits_mut(&mut self) -> &mut Retransmits {
        self.sent_frames.retransmits_mut()
    }

    #[cfg(test)]
    pub(crate) fn simple_data_buf(buf: &'a mut TransmitBuf<'b>, capacity: usize) -> Self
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
        }
    }

    #[cfg(test)]
    pub(in crate::connection) fn stream_frames(&self) -> &frame::StreamMetaVec {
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
