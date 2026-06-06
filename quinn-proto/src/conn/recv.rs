//! The receive pipeline — symmetric to the send round.
//!
//! The endpoint already demuxes each datagram to a `PathId`, so inbound work splits the same way as
//! send: a **per-path** stage (header unprotect, AEAD decrypt against a frozen key-epoch snapshot,
//! PN expansion/dedup, ACK -> per-path congestion/RTT, ECN, loss detection, per-path `pending_acks`)
//! that touches only one `PathConn` + a read-only `ConnCore`; then a **serial merge** that applies
//! application-data frames into the shared stream state.
//!
//! Why the split is drawn here: per-path decode is CPU-heavy (AEAD) and independent across paths,
//! but stream reassembly + connection flow control are shared and must serialize. ACK/loss update
//! per-path state in the per-path stage; only STREAM/DATAGRAM/MAX_*/RESET/STOP_SENDING and
//! connection-scoped control defer to the merge.
//!
//! The serial merge is also where **credit-on-receipt** lives: connection AND per-stream
//! flow-control windows advance on buffered receipt up to a memory cap, so a slow path's reorder gap
//! does not freeze the window for a faster path. Both levels land together (a conn-only step buys
//! nothing — the per-stream gate would still pin at the read frontier); the mechanism is the
//! `receipt_cap` flag on the shared `StreamsState`/`Recv`, default off so the single-path connection
//! is unchanged. `apply_app_frames` surfaces the resulting MAX_DATA / MAX_STREAM_DATA work in
//! [`MergeOutcome`].

use std::cmp;
use std::time::Duration;

use bytes::Bytes;

use super::path_conn::decode_short_packet;
use super::{ConnCore, Connection, PathConn};
use crate::conn::paths::{PathId, PathState};
use crate::conn::datagrams::DatagramState;
use crate::conn::streams::StreamsState;
use crate::frame::{self, Frame};
use crate::packet::Epoch;
use crate::{ConnectionId, Dir, Instant, Side, TransportError};

/// Frames decoded from one path's inbound batch that must be applied to shared state in the serial
/// merge. ACK/loss are NOT here — they were applied per-path in the decode stage.
///
/// Holds owned [`Frame`] values; STREAM/DATAGRAM payloads are `Bytes` slices of the decrypted
/// datagram buffer, kept alive by ref-count across the merge (so they never borrow a Phase-B
/// thread's stack).
#[derive(Default)]
pub(super) struct DecodedFrames {
    /// Application-data and connection-scoped control frames, in arrival order, for [`apply_app_frames`].
    pub(super) frames: Vec<Frame>,
}

/// Result of the per-path decode stage for one decrypted 1-RTT payload.
pub(super) struct RecvOutcome {
    /// Whether the packet carried any ack-eliciting frame, so the peer is owed an ACK.
    pub(super) ack_eliciting: bool,
    /// Whether a received ACK newly acknowledged at least one of our in-flight packets.
    pub(super) newly_acked: bool,
    /// Application / connection-scoped frames deferred to the serial merge.
    pub(super) frames: DecodedFrames,
}

/// What the serial merge ([`apply_app_frames`]) wants the coordinator to do connection-wide after
/// folding one path's frames into the shared stream/datagram state.
#[derive(Default, Debug)]
pub(super) struct MergeOutcome {
    /// Buffered stream receipt advanced the connection window: queue a connection-level MAX_DATA.
    pub(super) max_data_pending: bool,
    /// Streams whose advertised window advanced on receipt and owe a MAX_STREAM_DATA (only under
    /// credit-on-receipt; empty otherwise). The coordinator queues these onto the Data space.
    pub(super) max_stream_data_pending: Vec<crate::StreamId>,
    /// At least one DATAGRAM arrived into a previously-empty queue: emit one `Event::DatagramReceived`.
    pub(super) datagram_received: bool,
}

/// Process the frames of one decrypted 1-RTT payload against a single path — the per-path receive
/// stage, independent of `ConnCore` and therefore the testable core of the receive path.
///
/// Path-local frames are applied here: an ACK feeds [`PathState::on_ack`] (per-path congestion / RTT
/// / ack-of-ack). PING and PADDING affect only ack-eliciting bookkeeping. Every other frame is
/// collected into [`DecodedFrames`] for the serial merge (breadth recv, not yet implemented). The
/// packet is then registered for acking via [`PathState::record_received`]. `pn` is the
/// already-expanded packet number; `ack_delay_exponent` and `peer_max_ack_delay` decode and clamp a
/// received ACK's delay for the RTT sample.
pub(super) fn process_payload(
    path: &mut PathState,
    now: Instant,
    pn: u64,
    payload: Bytes,
    ack_delay_exponent: u8,
    peer_max_ack_delay: Duration,
) -> Result<RecvOutcome, TransportError> {
    let mut ack_eliciting = false;
    let mut newly_acked = false;
    let mut frames = DecodedFrames::default();

    for frame in frame::Iter::new(
        payload,
        #[cfg(feature = "recv-ts")]
        false,
    )? {
        let frame = frame?;
        ack_eliciting |= frame.is_ack_eliciting();
        match frame {
            Frame::Ack(ack) => {
                let ack_delay = cmp::min(
                    peer_max_ack_delay,
                    Duration::from_micros(ack.delay << ack_delay_exponent),
                );
                newly_acked |= path.on_ack(now, &ack, ack_delay)?.newly_acked;
            }
            Frame::Padding | Frame::Ping => {}
            // Everything else is connection-shared (or not yet ported) and is deferred to the serial
            // merge so the per-path stage never touches shared state. PATH_CHALLENGE/RESPONSE and
            // IMMEDIATE_ACK are path-local but harmless to defer for now (TODO: apply them here).
            other => frames.frames.push(other),
        }
    }

    path.record_received(now, pn, ack_eliciting);
    Ok(RecvOutcome {
        ack_eliciting,
        newly_acked,
        frames,
    })
}

/// Serial-merge core: apply the connection-shared frames collected from one path's inbound packets
/// into the shared stream and datagram state. Independent of `ConnCore`, so unit-testable with a
/// bare [`StreamsState`] + [`DatagramState`].
///
/// Handles the application-data frame set — STREAM, DATAGRAM, MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS,
/// RESET_STREAM, STOP_SENDING — plus the validate-only BLOCKED frames. The validation that the
/// legacy dispatch performed inline (STOP_SENDING / STREAM_DATA_BLOCKED stream-role checks,
/// STREAMS_BLOCKED limit) is replicated here against `side`. CRYPTO, NEW_TOKEN, connection-ID and
/// path-control frames are not handled yet (they need core plumbing the rewrite has not ported);
/// they are skipped, not errored.
pub(super) fn apply_app_frames(
    streams: &mut StreamsState,
    datagrams: &mut DatagramState,
    side: Side,
    datagram_window: &Option<usize>,
    frames: DecodedFrames,
) -> Result<MergeOutcome, TransportError> {
    let mut out = MergeOutcome::default();
    for frame in frames.frames {
        match frame {
            Frame::Stream(f) => {
                // v0: use the frame's own data length as the assembler allocation estimate. The
                // legacy path passes the whole-packet payload length for better pre-sizing; carry
                // that through `DecodedFrames` later (the assembler's bound is `<=`, so this is safe).
                let allocation = f.data.len();
                if streams.received(f, allocation)?.should_transmit() {
                    out.max_data_pending = true;
                }
            }
            Frame::Datagram(f) => {
                if datagrams.received(f, datagram_window)? {
                    out.datagram_received = true;
                }
            }
            Frame::MaxData(frame::MaxData(n)) => streams.received_max_data(n),
            Frame::MaxStreamData(frame::MaxStreamData { id, offset }) => {
                streams.received_max_stream_data(id, offset)?;
            }
            Frame::MaxStreams(frame::MaxStreams { dir, count }) => {
                streams.received_max_streams(dir, count)?;
            }
            Frame::ResetStream(f) => {
                if streams.received_reset(f)?.should_transmit() {
                    out.max_data_pending = true;
                }
            }
            Frame::StopSending(frame::StopSending { id, error_code }) => {
                // STOP_SENDING is only legal on a stream we can send on (legacy dispatch mod.rs:3510).
                if id.initiator() != side {
                    if id.dir() == Dir::Uni {
                        return Err(TransportError::STREAM_STATE_ERROR(
                            "STOP_SENDING on recv-only stream",
                        ));
                    }
                } else if streams.is_local_unopened(id) {
                    return Err(TransportError::STREAM_STATE_ERROR(
                        "STOP_SENDING on unopened stream",
                    ));
                }
                streams.received_stop_sending(id, error_code);
            }
            // BLOCKED frames carry no state to apply, only a peer signal; validate and drop.
            Frame::DataBlocked(_) => {}
            Frame::StreamDataBlocked(frame::StreamDataBlocked { id, .. }) => {
                if id.initiator() == side && id.dir() == Dir::Uni {
                    return Err(TransportError::STREAM_STATE_ERROR(
                        "STREAM_DATA_BLOCKED on send-only stream",
                    ));
                }
            }
            Frame::StreamsBlocked(frame::StreamsBlocked { limit, .. }) => {
                if limit > crate::MAX_STREAM_COUNT {
                    return Err(TransportError::FRAME_ENCODING_ERROR(
                        "unrepresentable stream limit",
                    ));
                }
            }
            // Out of breadth-recv scope: ACK/PING/PADDING are filtered before collection; CRYPTO,
            // NEW_TOKEN, connection-ID and path-control frames need ConnCore plumbing not yet ported.
            _ => {}
        }
    }
    // Under credit-on-receipt, STREAM receipt may have advanced per-stream windows; collect the
    // streams that now owe a MAX_STREAM_DATA so the coordinator queues them. Empty when the flag is
    // off (the single-path default), so this is a no-op for the live path.
    out.max_stream_data_pending
        .extend(streams.take_receipt_max_stream_data());
    Ok(out)
}

impl Connection {
    /// Per-path decode stage. Touches only `path` + an immutable key-epoch view of `core`.
    ///
    /// Decrypts each datagram in this path's batch against the connection's frozen Data-epoch keys,
    /// expands its packet number against the path's receive state, then runs [`process_payload`].
    /// ACK/loss are applied per path here; the returned [`DecodedFrames`] are the application /
    /// connection-scoped frames for the serial merge. Any incoming key update is detected here but
    /// applied by the coordinator between rounds (never mid-stage), so the key snapshot is stable.
    fn decode_path(
        path: &mut PathConn,
        core: &ConnCore,
        datagrams: &[(Instant, Bytes)],
    ) -> Result<(DecodedFrames, crate::conn::paths::LostFrames), TransportError> {
        let mut frames = DecodedFrames::default();
        let lost = crate::conn::paths::LostFrames::default();
        let Some(keys) = core.spaces[Epoch::Data].crypto_keys() else {
            return Ok((frames, lost)); // no 1-RTT keys yet: nothing to decode in this stage
        };
        let cid_len = path.state.local_cid_len();
        let multipath = core.rem_max_path_id.is_some();
        let nonce_path_id = multipath.then_some(path.id);
        // TODO: ConnCore should carry the peer's ack_delay_exponent (peer transport params); use the
        // protocol default until the handshake/params port lands.
        let ack_delay_exponent = crate::transport_parameters::TransportParameters::default()
            .ack_delay_exponent
            .into_inner() as u8;
        let peer_max_ack_delay = core.ack_frequency.peer_max_ack_delay();

        let mut newly_acked = false;
        let mut last_now = None;
        for (now, bytes) in datagrams {
            last_now = Some(*now);
            let rx = path.state.data_largest_received();
            let Some((pn, payload)) = decode_short_packet(
                bytes::BytesMut::from(&bytes[..]),
                keys,
                cid_len,
                nonce_path_id,
                rx,
            ) else {
                continue; // undecryptable / malformed header: drop the datagram
            };
            let outcome = process_payload(
                &mut path.state,
                *now,
                pn,
                payload.freeze(),
                ack_delay_exponent,
                peer_max_ack_delay,
            )?;
            frames.frames.extend(outcome.frames.frames);
            newly_acked |= outcome.newly_acked;
        }

        // ACK-triggered loss detection + timer re-arm. Order matters: detect_lost(due_to_ack) runs
        // first (it recomputes loss_time), then the PTO backoff is reset, then the timer is re-armed
        // from the fresh loss_time / in-flight. The returned lost frames are re-pooled by the caller
        // (needs `&mut ConnCore`, which this `&ConnCore` stage cannot hold). `peer_validated = true`
        // at established scope.
        let lost = if newly_acked {
            let now = last_now.expect("a decoded packet implies a timestamp");
            let max_ack_delay = core.ack_frequency.max_ack_delay_for_pto();
            let congestion_period = (path.state.pto_base().unwrap_or(Duration::ZERO) + max_ack_delay)
                * core.config.persistent_congestion_threshold;
            let lost = path.state.detect_lost(
                now,
                core.config.time_threshold,
                core.config.packet_threshold as u64,
                congestion_period,
                true,
            );
            path.state.reset_pto_count();
            let armed = path
                .state
                .arm_loss_detection(max_ack_delay, true, core.state.is_closed());
            path.timers
                .set_or_stop(crate::conn::timer::PathTimer::LossDetection, armed);
            lost
        } else {
            lost
        };
        Ok((frames, lost))
    }

    /// Serial merge. Folds the frames collected per path into shared `ConnCore` state via
    /// [`apply_app_frames`], then queues the flow-control updates it produced onto the Data space so
    /// the coordinator emits them. Single-writer, so it is the receive-side coordination point.
    ///
    /// This is where credit-on-receipt becomes visible to the peer: as data is buffered, the merge
    /// raises the advertised windows and marks MAX_DATA / MAX_STREAM_DATA pending here; the
    /// coordinator drains them via [`crate::conn::streams::StreamsState::draw_flow_control_frames`].
    fn apply_decoded(
        &mut self,
        decoded: Vec<(PathId, DecodedFrames)>,
    ) -> Result<(), TransportError> {
        let (core, _paths) = self.split();
        let window = core.config.datagram_receive_buffer_size;
        let side = core.side;
        for (_path_id, frames) in decoded {
            let out = apply_app_frames(
                &mut core.streams,
                &mut core.datagrams,
                side,
                &window,
                frames,
            )?;
            let pending = &mut core.spaces[Epoch::Data].pending;
            pending.max_data |= out.max_data_pending;
            pending.max_stream_data.extend(out.max_stream_data_pending);
            if out.datagram_received {
                core.events
                    .push_back(crate::conn::Event::DatagramReceived);
            }
            // TODO: call `core.streams.set_credit_on_receipt(Some(cap))` at ConnCore construction so
            // credit-on-receipt is active on a production (non-test) connection.
        }
        Ok(())
    }

    /// Public receive entry. Groups the inbound batch by path (the endpoint tags each datagram with
    /// its `PathId`), runs `decode_path` per path (concurrently in Phase B), then `apply_decoded`
    /// once. `batch` is `(path, recv_time, decrypted-on-the-wire bytes)` per datagram.
    ///
    /// This takes an already-demuxed per-path batch; the coalesced-`PartialDecode` endpoint event
    /// plumbing (`handle_event`) is wired in the endpoint-integration step.
    pub fn handle_datagrams(
        &mut self,
        batch: Vec<(PathId, Instant, Bytes)>,
    ) -> Result<(), TransportError> {
        // Group by path, preserving arrival order within each path.
        let mut by_path: Vec<(PathId, Vec<(Instant, Bytes)>)> = Vec::new();
        for (id, now, bytes) in batch {
            match by_path.iter_mut().find(|(p, _)| *p == id) {
                Some((_, group)) => group.push((now, bytes)),
                None => by_path.push((id, vec![(now, bytes)])),
            }
        }

        // Per-path decode stage (Phase B parallelizes this across paths). Each yields the frames
        // to merge plus any frames recovered from ACK-triggered loss detection (to re-pool).
        let mut decoded = Vec::with_capacity(by_path.len());
        let mut all_lost = Vec::new();
        let mut last_now = None;
        for (id, group) in &by_path {
            last_now = group.last().map(|(n, _)| *n).or(last_now);
            let (core, paths) = self.split();
            let Some(path) = paths.get_mut(*id) else {
                continue; // datagram tagged with an unknown path: drop
            };
            let (frames, lost) = Self::decode_path(path, core, group)?;
            decoded.push((*id, frames));
            if lost.any_lost {
                all_lost.push(lost);
            }
        }

        // Re-pool frames from packets ACKs declared lost (needs `&mut ConnCore`).
        if !all_lost.is_empty() {
            let (core, _paths) = self.split();
            for lost in all_lost {
                core.apply_lost_frames(lost);
            }
        }

        // Single serial merge into shared state.
        self.apply_decoded(decoded)?;

        // Authenticated receipt refreshes the connection idle timer (and re-permits the next send to
        // refresh it too).
        if let Some(now) = last_now {
            let pto_max = self.pto_max();
            self.core.permit_idle_reset = true;
            self.core.reset_idle_timeout(now, pto_max);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroUsize;

    use bytes::BytesMut;
    use rand::SeedableRng;

    use super::super::path_conn::encode_short_packet;
    use super::super::testing::identity_keys;
    use crate::coding::Encodable;
    use crate::crypto::Keys;

    /// The protocol-default `max_ack_delay` (25 ms) — the clamp applied to a decoded ACK delay.
    const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(25);
    /// The protocol-default ACK delay exponent.
    const DEFAULT_ACK_DELAY_EXPONENT: u8 = 3;

    /// Encode a single 1-RTT packet on `path` carrying `frames`, account it as sent, and return the
    /// on-the-wire bytes. `ack_eliciting`/`ack_largest` describe the packet for loss accounting.
    fn emit_packet(
        path: &mut PathState,
        keys: &Keys,
        rng: &mut impl rand::Rng,
        now: Instant,
        ack_eliciting: bool,
        write: impl FnOnce(&mut crate::conn::TransmitBuf) -> Option<u64>,
    ) -> Vec<u8> {
        let dst = path.active_rem_cid().expect("path has an active remote CID");
        let (pn, largest_acked) = path.alloc_data_pn(rng);
        let mut buf = Vec::new();
        let (size, _seg, ack_largest) = encode_short_packet(
            &mut buf,
            1200,
            NonZeroUsize::new(1).unwrap(),
            dst,
            pn,
            largest_acked,
            false,
            false,
            None,
            keys,
            |tbuf| (false, write(tbuf)),
        );
        path.record_sent(now, pn, size as u16, ack_eliciting, ack_largest);
        buf
    }

    /// Decode + apply one received packet `bytes` onto `path` via the real receive stage.
    fn deliver(path: &mut PathState, keys: &Keys, now: Instant, bytes: &[u8]) -> RecvOutcome {
        let rx = path.data_largest_received();
        let (pn, payload) =
            decode_short_packet(BytesMut::from(bytes), keys, path.local_cid_len(), None, rx)
                .expect("decode of received packet failed");
        process_payload(
            path,
            now,
            pn,
            payload.freeze(),
            DEFAULT_ACK_DELAY_EXPONENT,
            DEFAULT_MAX_ACK_DELAY,
        )
        .expect("frame processing failed")
    }

    // The whole ACK loop runs end-to-end across two paths through the real encode/decode/frame-parse
    // /on_ack code: a sender emits two ack-eliciting PING packets, a receiver records them and emits
    // an ACK, and the sender's ACK processing frees its in-flight bytes.
    #[test]
    fn ack_loop_two_paths_frees_in_flight() {
        let keys = identity_keys();
        let mut rng = rand::rngs::StdRng::from_seed([7u8; 32]);
        let now = Instant::now();
        let mut sender = PathState::active_test_path();
        let mut receiver = PathState::active_test_path();

        // Sender emits two ack-eliciting PING packets; receiver decodes + records each for acking.
        let mut sent_bytes = 0u64;
        for _ in 0..2 {
            let pkt = emit_packet(&mut sender, &keys, &mut rng, now, true, |tbuf| {
                frame::Ping.encode(tbuf);
                None
            });
            sent_bytes += pkt.len() as u64;
            let outcome = deliver(&mut receiver, &keys, now, &pkt);
            assert!(outcome.ack_eliciting, "PING packet is ack-eliciting");
            assert!(!outcome.newly_acked, "no ACK in a PING packet");
        }
        assert_eq!(
            sender.in_flight_bytes(),
            sent_bytes,
            "both sent packets are in flight"
        );

        // After two ack-eliciting packets the receiver owes an immediate ACK.
        let (acks_pending, ..) = receiver.send_obligations();
        assert!(acks_pending, "receiver should have a pending ACK to send");

        // Receiver emits an ACK-only (non-ack-eliciting) packet covering the two PINGs. Inlined
        // rather than via `emit_packet` because the frame closure itself borrows `receiver`
        // (`write_ack` is `&mut self`), which can't coexist with the helper's `&mut path`.
        let dst = receiver.active_rem_cid().unwrap();
        let (pn, largest_acked) = receiver.alloc_data_pn(&mut rng);
        let mut ack_pkt = Vec::new();
        let (size, _seg, ack_largest) = encode_short_packet(
            &mut ack_pkt,
            1200,
            NonZeroUsize::new(1).unwrap(),
            dst,
            pn,
            largest_acked,
            false,
            false,
            None,
            &keys,
            |tbuf| {
                let largest = receiver.write_ack(now, false, PathId::INITIAL, tbuf);
                (false, largest)
            },
        );
        assert!(ack_largest.is_some(), "the ACK packet carries an ACK frame");
        receiver.record_sent(now, pn, size as u16, false, ack_largest);

        // Sender decodes the ACK; on_ack frees the in-flight bytes.
        let later = now + Duration::from_millis(10);
        let outcome = deliver(&mut sender, &keys, later, &ack_pkt);
        assert!(outcome.newly_acked, "the ACK newly-acknowledges the in-flight packets");
        assert_eq!(
            sender.in_flight_bytes(),
            0,
            "in-flight is freed after the ACK round-trips"
        );
    }

    // A duplicate packet number is detected by the receive stage and reported by record_received.
    #[test]
    fn duplicate_packet_is_detected() {
        let keys = identity_keys();
        let mut rng = rand::rngs::StdRng::from_seed([9u8; 32]);
        let now = Instant::now();
        let mut sender = PathState::active_test_path();
        let mut receiver = PathState::active_test_path();

        let pkt = emit_packet(&mut sender, &keys, &mut rng, now, true, |tbuf| {
            frame::Ping.encode(tbuf);
            None
        });

        // First delivery is fresh; a byte-identical replay is a duplicate.
        let (pn, payload) = decode_short_packet(
            BytesMut::from(&pkt[..]),
            &keys,
            receiver.local_cid_len(),
            None,
            receiver.data_largest_received(),
        )
        .unwrap();
        assert!(
            !receiver.record_received(now, pn, true),
            "first receipt is not a duplicate"
        );
        assert!(
            receiver.record_received(now, pn, true),
            "byte-identical replay is a duplicate"
        );
        let _ = payload;
    }

    use crate::{StreamEvent, StreamId};
    use bytes::Bytes;

    /// A server-side stream state generous enough to accept peer streams 0..128 in both directions.
    fn server_streams() -> StreamsState {
        StreamsState::new(
            Side::Server,
            128u32.into(),          // max_remote_uni
            128u32.into(),          // max_remote_bi
            1024 * 1024,            // send_window
            (1024 * 1024u32).into(), // receive_window
            (1024 * 1024u32).into(), // stream_receive_window
        )
    }

    // The serial merge routes each application-data frame to the right shared-state handler: STREAM
    // makes a stream readable, MAX_STREAMS raises a limit, DATAGRAM lands in the receive queue.
    #[test]
    fn merge_routes_app_frames() {
        let mut streams = server_streams();
        let mut datagrams = DatagramState::default();
        let client_uni0 = StreamId::new(Side::Client, Dir::Uni, 0);

        let frames = DecodedFrames {
            frames: vec![
                Frame::Stream(frame::Stream {
                    id: client_uni0,
                    offset: 0,
                    fin: true,
                    data: Bytes::from_static(b"hello multipath"),
                }),
                Frame::MaxStreams(frame::MaxStreams {
                    dir: Dir::Bi,
                    count: 200,
                }),
                Frame::Datagram(frame::Datagram {
                    data: Bytes::from_static(b"dgram"),
                }),
            ],
        };

        let out = apply_app_frames(&mut streams, &mut datagrams, Side::Server, &Some(65536), frames)
            .expect("merge should succeed");
        assert!(
            !out.max_data_pending,
            "unread stream data issues no connection credit yet (read-coupled window)"
        );
        assert!(out.datagram_received, "the datagram landed in an empty queue");

        // The first STREAM frame on a peer-initiated stream surfaces as Opened (subsequent frames
        // would be Readable); MAX_STREAMS raising our limit surfaces as Available.
        let mut opened_uni = false;
        let mut available_bi = false;
        while let Some(ev) = streams.poll() {
            match ev {
                StreamEvent::Opened { dir: Dir::Uni } => opened_uni = true,
                StreamEvent::Available { dir: Dir::Bi } => available_bi = true,
                _ => {}
            }
        }
        assert!(opened_uni, "STREAM frame should have opened the peer uni stream");
        assert!(available_bi, "MAX_STREAMS should have raised the bidi stream limit");

        assert_eq!(
            datagrams.recv().as_deref(),
            Some(&b"dgram"[..]),
            "the merged datagram is drainable"
        );
    }

    // The merge replicates the legacy receipt-time validation: STOP_SENDING on a stream that is
    // receive-only for us is a STREAM_STATE_ERROR.
    #[test]
    fn merge_rejects_stop_sending_on_recv_only() {
        let mut streams = server_streams();
        let mut datagrams = DatagramState::default();
        // A client-initiated unidirectional stream is receive-only for the server.
        let recv_only = StreamId::new(Side::Client, Dir::Uni, 0);
        let frames = DecodedFrames {
            frames: vec![Frame::StopSending(frame::StopSending {
                id: recv_only,
                error_code: 0u32.into(),
            })],
        };
        let err = apply_app_frames(&mut streams, &mut datagrams, Side::Server, &None, frames)
            .expect_err("STOP_SENDING on a recv-only stream must error");
        assert_eq!(
            err,
            TransportError::STREAM_STATE_ERROR("STOP_SENDING on recv-only stream")
        );
    }

    // With credit-on-receipt enabled on the shared stream state, the merge advances the connection
    // and per-stream windows on buffered receipt and surfaces both as pending sends in MergeOutcome.
    #[test]
    fn merge_credit_on_receipt_advances_windows() {
        // Small windows so a modest frame crosses the 1/8 emission thresholds.
        let mut streams = StreamsState::new(
            Side::Server,
            128u32.into(),         // max_remote_uni
            128u32.into(),         // max_remote_bi
            64 * 1024,             // send_window
            (8 * 1024u32).into(),  // receive_window
            (8 * 1024u32).into(),  // stream_receive_window
        );
        streams.set_credit_on_receipt(Some(32 * 1024));
        let mut datagrams = DatagramState::default();
        let id = StreamId::new(Side::Client, Dir::Uni, 0);

        let frames = DecodedFrames {
            frames: vec![Frame::Stream(frame::Stream {
                id,
                offset: 0,
                fin: false,
                data: Bytes::from_static(&[0; 4096]),
            })],
        };
        let out = apply_app_frames(&mut streams, &mut datagrams, Side::Server, &None, frames)
            .expect("merge should succeed");
        assert!(
            out.max_data_pending,
            "buffered receipt advanced the connection window enough to send MAX_DATA"
        );
        assert!(
            out.max_stream_data_pending.contains(&id),
            "the stream advanced its window on receipt and owes a MAX_STREAM_DATA"
        );
    }

    // End-to-end through the per-path stage AND the merge: encode a MAX_STREAMS packet, decode and
    // collect it via process_payload, then apply it to shared stream state via apply_app_frames.
    #[test]
    fn full_pipeline_collects_and_merges_a_control_frame() {
        let keys = identity_keys();
        let mut rng = rand::rngs::StdRng::from_seed([3u8; 32]);
        let now = Instant::now();
        let mut sender = PathState::active_test_path();
        let mut receiver = PathState::active_test_path();

        let pkt = emit_packet(&mut sender, &keys, &mut rng, now, true, |tbuf| {
            frame::MaxStreams {
                dir: Dir::Bi,
                count: 200,
            }
            .encode(tbuf);
            None
        });
        let outcome = deliver(&mut receiver, &keys, now, &pkt);
        assert!(outcome.ack_eliciting, "MAX_STREAMS is ack-eliciting");
        assert_eq!(
            outcome.frames.frames.len(),
            1,
            "exactly one collected control frame (PADDING is filtered)"
        );

        let mut streams = server_streams();
        let mut datagrams = DatagramState::default();
        apply_app_frames(&mut streams, &mut datagrams, Side::Server, &None, outcome.frames)
            .expect("merge of collected frames should succeed");

        let mut available_bi = false;
        while let Some(ev) = streams.poll() {
            if matches!(ev, StreamEvent::Available { dir: Dir::Bi }) {
                available_bi = true;
            }
        }
        assert!(
            available_bi,
            "the collected MAX_STREAMS raised the bidi limit after the merge"
        );
    }
}
