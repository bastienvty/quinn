//! [`PathConn`] — all per-path state, independently borrowable.
//!
//! One `PathConn` per `PathId`. It owns everything that is per-path in multipath QUIC, so the
//! coordinator can hand out disjoint `&mut PathConn` and per-path work never aliases. Connection
//! crypto keys and the shared stream buffers live in [`super::ConnCore`] and are read immutably.

use std::num::NonZeroUsize;

use crate::conn::paths::{PathId, PathState};
use crate::conn::timer::{PathTimer, PathTimerTable};
use bytes::BufMut;

use crate::coding::Encodable;
use crate::conn::TransmitBuf;
use crate::crypto::Keys;
use crate::frame;
use crate::packet::{Epoch, Header, PacketNumber};
use crate::{ConnectionId, Instant, StreamId, Transmit};

/// Per-path connection state.
///
/// Reuses the proven [`PathState`] wholesale — it already bundles the per-path packet-number space,
/// `PathData` (RTT/congestion/pacing/anti-amp/MTUD/status), CID state, the migration `prev` snapshot
/// (+ generation tag), and per-path stats. The only addition is the per-path timer set, moved here
/// out of the connection-global timer table so a path can arm/disarm its own timers without touching
/// shared state — a prerequisite for independent per-path execution.
pub(crate) struct PathConn {
    pub(crate) id: PathId,
    /// Per-path network + PN-space state (reused from the existing module).
    pub(crate) state: PathState,
    /// Per-path timers (LossDetection/Pacing/PathValidation/MaxAckDelay/KeepAlive/Idle/Abandon/…).
    pub(crate) timers: PathTimerTable,
}

/// What the coordinator assigned this path to emit this round (see [`super::coordinator`]).
#[derive(Clone)]
pub struct PathSendJob {
    /// Byte budget for this round (whole MTUs), from cwnd/pacing/anti-amp.
    pub budget_bytes: u32,
    /// Pre-encoded STREAM frames for this path, drawn from the shared send buffers by the
    /// coordinator (v0). The eventual range-based reservation (disjoint per-path ranges +
    /// reinjection) replaces this with read-on-emit slices.
    pub stream_bytes: Vec<u8>,
    /// Path-bound obligations that must go out on THIS path, pre-congestion-check (the liveness
    /// guarantee that replaces the old `priority_path` bypass): ACKs, loss probe, challenge/response.
    pub obligations: PathObligations,
    /// Whether this path carries this round's connection-scoped control frames (strategy 2).
    pub carrier: bool,
    /// Pre-encoded connection-scoped control frames for the carrier path, drained from the any-path
    /// pool by the coordinator (empty for non-carrier paths).
    pub control: Vec<u8>,
}

/// Path-bound send obligations. These are emitted on their owning path regardless of scheduler
/// weight, and (probes/challenges) regardless of the congestion gate — preventing the flow-control
/// deadlock the old `priority_path` guarded against.
#[derive(Default, Clone, Copy)]
pub struct PathObligations {
    pub acks: bool,
    pub loss_probe: bool,
    pub immediate_ack: bool,
    pub ping: bool,
    pub challenge: bool,
    pub response: bool,
    pub mtud_probe: Option<u16>,
}

impl PathObligations {
    /// Whether this path must be emitted this round even if the scheduler weighted it to zero.
    pub fn must_emit(&self) -> bool {
        self.acks
            || self.loss_probe
            || self.immediate_ack
            || self.ping
            || self.challenge
            || self.response
            || self.mtud_probe.is_some()
    }
}

impl PathConn {
    /// Loss probes / ACKs / challenges must always be schedulable on their own path; PTO/idle
    /// timers must keep arming even when the scheduler declines the path (no deferred recovery).
    pub(crate) fn obligations(&self) -> PathObligations {
        let (acks, loss_probe, immediate_ack, ping, challenge, response) =
            self.state.send_obligations();
        PathObligations {
            acks,
            loss_probe,
            immediate_ack,
            ping,
            challenge,
            response,
            // TODO: wire from PathData MTUD when `emit` lands (probe size, if one is due).
            mtud_probe: None,
        }
    }

    /// Current path MTU, if active.
    pub(crate) fn current_mtu(&self) -> Option<u16> {
        self.state.current_mtu()
    }

    /// Emit one path's datagram for this round: borrows only `self` plus an immutable core view
    /// (keys, reserved SendBuffer ranges). Must not mutate `ConnCore`.
    ///
    /// Reuses [`TransmitBuf`] for the byte/GSO layer; the 1-RTT packet build itself is rewritten
    /// here for the `ConnCore`/`PathConn` split (rather than porting the `&mut Connection`-coupled
    /// `PacketBuilder`).
    pub(crate) fn emit(
        &mut self,
        job: &PathSendJob,
        core: &mut super::ConnCore,
        buf: &mut Vec<u8>,
        now: Instant,
    ) -> Option<Transmit> {
        let mtu = self.current_mtu()? as usize;
        let datagrams = NonZeroUsize::new(((job.budget_bytes as usize) / mtu).max(1))?;
        let dst_cid = self.state.active_rem_cid()?;
        // PN allocation is path-local; the RNG (skip-PN filter) is drawn here in Phase A's
        // single-threaded path — Phase B moves this into the coordinator so emit can take `&ConnCore`.
        let (exact_number, peer_largest_acked) = self.state.alloc_data_pn(&mut core.rng);
        let multipath = core.rem_max_path_id.is_some();
        let (spin, key_phase) = (core.spin, core.key_phase);
        let path_id = self.id;
        let keys = core.spaces[Epoch::Data].crypto_keys()?;

        // Build the packet via the testable encoder; the closure writes this round's frames and
        // returns `(needs_min_mtu_padding, (ack_eliciting, ack_largest))`.
        let (size, segment_size, (ack_eliciting, ack_largest)) = encode_short_packet(
            buf,
            mtu,
            datagrams,
            dst_cid,
            exact_number,
            peer_largest_acked,
            spin,
            key_phase,
            multipath.then_some(path_id),
            keys,
            |tbuf| {
                let mut ack_eliciting = false;
                let mut needs_min_mtu_pad = false;
                // Connection-scoped control frames (carrier path only; pre-encoded by the
                // coordinator). These are ack-eliciting.
                if !job.control.is_empty() {
                    tbuf.put_slice(&job.control);
                    ack_eliciting = true;
                }
                // Pre-encoded STREAM frames for this path (drawn by the coordinator). Ack-eliciting.
                if !job.stream_bytes.is_empty() {
                    tbuf.put_slice(&job.stream_bytes);
                    ack_eliciting = true;
                }
                if job.obligations.ping || job.obligations.loss_probe {
                    frame::Ping.encode(tbuf);
                    if job.obligations.ping {
                        self.state.clear_ping();
                    }
                    // Draw down the owed-probe count so the path stops force-emitting probes once
                    // the PTO is satisfied (the legacy code never decremented this).
                    if job.obligations.loss_probe {
                        self.state.take_loss_probe();
                    }
                    ack_eliciting = true;
                }
                let (pv, pv_pad) = self.state.write_path_validation(tbuf);
                ack_eliciting |= pv;
                needs_min_mtu_pad |= pv_pad;
                let ack_largest = if job.obligations.acks {
                    self.state.write_ack(now, multipath, path_id, tbuf)
                } else {
                    None
                };
                // TODO: carrier control (any-path pool), stream_slices.
                (needs_min_mtu_pad, (ack_eliciting, ack_largest))
            },
        );

        let (source, destination, dscp, ecn) = self.state.send_addressing(core.dscp)?;
        self.state
            .record_sent(now, exact_number, size as u16, ack_eliciting, ack_largest);
        // Arm the loss-detection timer for this path (loss-time mode if a reorder gap is pending,
        // else PTO). Only a congestion-controlled packet (size != 0) re-arms; pure ACK-only packets
        // (size folded to 0) do not. `peer_validated = true` at established scope.
        if size != 0 {
            let armed = self.state.arm_loss_detection(
                core.ack_frequency.max_ack_delay_for_pto(),
                true,
                core.state.is_closed(),
            );
            self.timers.set_or_stop(PathTimer::LossDetection, armed);
        }
        Some(Transmit {
            source,
            destination,
            dscp,
            ecn,
            size,
            segment_size,
            path_id,
        })
    }

    /// Emit a single CONNECTION_CLOSE packet on this path (the closing-transmit path). Not tracked
    /// for loss recovery: while closing, the close is re-sent in response to each inbound packet
    /// (RFC 9000 §10.2.1), not retransmitted by the loss timer.
    pub(crate) fn emit_close(
        &mut self,
        core: &mut super::ConnCore,
        close: &frame::Close,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        let mtu = self.current_mtu()? as usize;
        let dst_cid = self.state.active_rem_cid()?;
        let (exact_number, peer_largest_acked) = self.state.alloc_data_pn(&mut core.rng);
        let multipath = core.rem_max_path_id.is_some();
        let (spin, key_phase) = (core.spin, core.key_phase);
        let path_id = self.id;
        let keys = core.spaces[Epoch::Data].crypto_keys()?;
        let (size, segment_size, ()) = encode_short_packet(
            buf,
            mtu,
            NonZeroUsize::new(1)?,
            dst_cid,
            exact_number,
            peer_largest_acked,
            spin,
            key_phase,
            multipath.then_some(path_id),
            keys,
            |tbuf| {
                close.encoder(mtu.saturating_sub(64)).encode(tbuf);
                (false, ())
            },
        );
        let (source, destination, dscp, ecn) = self.state.send_addressing(core.dscp)?;
        Some(Transmit {
            source,
            destination,
            dscp,
            ecn,
            size,
            segment_size,
            path_id,
        })
    }
}

/// Encode one 1-RTT short-header packet into `buf`: header, frames (via `write_frames`), padding,
/// AEAD encryption (path id in the nonce) and header protection. Returns
/// `(datagram_size, gso_segment_size, extra)` where `extra` is whatever `write_frames` returned.
///
/// This is the testable core of [`PathConn::emit`], independent of connection state. `write_frames`
/// returns `(needs_min_mtu_padding, extra)`.
pub(super) fn encode_short_packet<R>(
    buf: &mut Vec<u8>,
    mtu: usize,
    max_datagrams: NonZeroUsize,
    dst_cid: ConnectionId,
    exact_number: u64,
    peer_largest_acked: u64,
    spin: bool,
    key_phase: bool,
    nonce_path_id: Option<PathId>,
    keys: &Keys,
    write_frames: impl FnOnce(&mut TransmitBuf) -> (bool, R),
) -> (usize, Option<usize>, R) {
    let sample_size = keys.header.local.sample_size();
    let tag_len = keys.packet.local.tag_len();

    let mut tbuf = TransmitBuf::new(buf, max_datagrams, mtu);
    tbuf.start_new_datagram();

    let number = PacketNumber::new(exact_number, peer_largest_acked);
    let header = Header::Short {
        dst_cid,
        number,
        spin,
        key_phase,
    };
    let partial_encode = header.encode(&mut tbuf);
    let header_len = tbuf.len();

    let (needs_min_mtu_pad, extra) = write_frames(&mut tbuf);

    // Header-protection-sampling and stateless-reset-indistinguishability floor.
    let mut min_size = Ord::max(
        header_len + (sample_size + 4).saturating_sub(number.len() + tag_len),
        partial_encode.start + dst_cid.len() + 6,
    );
    if needs_min_mtu_pad {
        min_size = min_size.max((crate::MIN_INITIAL_SIZE as usize).saturating_sub(tag_len));
    }
    if tbuf.len() < min_size {
        tbuf.put_bytes(0, min_size - tbuf.len());
    }
    tbuf.put_bytes(0, tag_len);

    let encode_start = partial_encode.start;
    let packet_buf = &mut tbuf.as_mut_slice()[encode_start..];
    partial_encode.finish(
        nonce_path_id,
        packet_buf,
        &*keys.header.local,
        Some((exact_number, &*keys.packet.local)),
    );

    let size = tbuf.len();
    let segment_size = match tbuf.num_datagrams() {
        1 => None,
        _ => Some(tbuf.segment_size()),
    };
    (size, segment_size, extra)
}

/// Decode + decrypt one 1-RTT short-header packet — the receive mirror of [`encode_short_packet`].
/// Returns `(expanded_packet_number, plaintext_payload)`. Independent of connection state; the
/// testable core of the receive path (full frame processing / ACK / reassembly build on top).
pub(super) fn decode_short_packet(
    bytes: bytes::BytesMut,
    keys: &Keys,
    cid_len: usize,
    nonce_path_id: Option<PathId>,
    rx_packet: u64,
) -> Option<(u64, bytes::BytesMut)> {
    use crate::crypto::PacketKey as _;
    let (partial, _rest) = crate::packet::PartialDecode::new(
        bytes,
        &crate::FixedLengthConnectionIdParser::new(cid_len),
        &[1],
        false,
    )
    .ok()?;
    let mut packet = partial.finish(Some(&*keys.header.remote)).ok()?;
    let number = packet.header.number()?.expand(rx_packet + 1);
    keys.packet
        .remote
        .decrypt(
            nonce_path_id.map(|id| id.into()),
            number,
            &packet.header_data,
            &mut packet.payload,
        )
        .ok()?;
    Some((number, packet.payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conn::testing::identity_keys;

    // The whole send-path encoder actually runs: header + frame + padding + (identity) AEAD/HP.
    #[test]
    fn encode_short_packet_round_trips_a_ping() {
        let keys = identity_keys();
        let cid = ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let mut buf = Vec::new();
        let (size, seg, ()) = encode_short_packet(
            &mut buf,
            1200,
            NonZeroUsize::new(1).unwrap(),
            cid,
            0,
            0,
            false,
            false,
            None,
            &keys,
            |tbuf| {
                frame::Ping.encode(tbuf);
                (false, ())
            },
        );

        assert!(size > 0, "encoder produced no bytes");
        assert_eq!(seg, None, "expected a single datagram");
        assert_eq!(buf.len(), size);

        // Identity crypto leaves the payload readable. Short header = flag + DCID + packet number;
        // the low two flag bits hold (pn_len - 1) since the header isn't protected here.
        let pn_len = (buf[0] & 0x03) as usize + 1;
        let header_len = 1 + cid.len() + pn_len;
        let mut expected = Vec::new();
        frame::Ping.encode(&mut expected);
        assert_eq!(
            &buf[header_len..header_len + expected.len()],
            &expected[..],
            "first frame should be PING"
        );
    }

    // Send and receive crypto agree: encode a PING, then decode it back through the receive path.
    #[test]
    fn encode_decode_short_packet_round_trips_a_ping() {
        let keys = identity_keys();
        let cid = ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let mut buf = Vec::new();
        let (size, _seg, ()) = encode_short_packet(
            &mut buf,
            1200,
            NonZeroUsize::new(1).unwrap(),
            cid,
            0,
            0,
            false,
            false,
            None,
            &keys,
            |tbuf| {
                frame::Ping.encode(tbuf);
                (false, ())
            },
        );
        assert!(size > 0);

        let (pn, payload) =
            decode_short_packet(bytes::BytesMut::from(&buf[..]), &keys, cid.len(), None, 0)
                .expect("decode failed");
        assert_eq!(pn, 0, "recovered packet number");

        let mut expected = Vec::new();
        frame::Ping.encode(&mut expected);
        assert_eq!(
            &payload[..expected.len()],
            &expected[..],
            "decoded payload should start with PING"
        );
    }
}
