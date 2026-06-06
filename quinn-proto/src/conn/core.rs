//! [`ConnCore`] — connection-shared state, mutated only by the coordinator / serial merge.
//!
//! Everything here is either connection-scoped or whose mutation must be serialized across paths.
//! During the parallel-capable per-path passes (see [`super::coordinator`]/[`super::recv`]),
//! `ConnCore` is borrowed **immutably**; all writes happen in the single-threaded coordinator pass
//! or the serial receive merge. That invariant is what keeps per-path work independent.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use rand::rngs::StdRng;

use crate::conn::ack_frequency::AckFrequencyState;
use crate::conn::datagrams::DatagramState;
use crate::conn::paths::PathId;
use crate::conn::spaces::PacketSpace;
use crate::conn::timer::TimerTable;
use crate::conn::{Event, State, streams::StreamsState};
use crate::crypto::Session;
use crate::packet::Epoch;
use crate::shared::EndpointEventInner;
use crate::{Instant, Side, TransportConfig, VarInt};

/// Connection-shared state.
///
/// Field clusters mirror the design's §4.1/§6 ownership table. Fields are wired to real leaf types
/// incrementally; the still-commented clusters await module-visibility widening (`spaces`,
/// `datagrams`, `ack_frequency`, `crypto`).
pub(crate) struct ConnCore {
    // --- identity / lifecycle ---
    pub(crate) side: Side,
    pub(crate) state: State, // handshake / established / closing / draining FSM
    pub(crate) config: Arc<TransportConfig>,
    pub(crate) version: u32,
    /// Connection RNG (PN skip filter, spin/grease randomness). Drawn only in the coordinator pass.
    pub(crate) rng: StdRng,

    // --- crypto (connection-wide 1-RTT keys; path id goes into the AEAD nonce, not the key) ---
    // The handshake `Session` is `None` until the handshake is ported; the 1-RTT data path reads its
    // keys from `spaces[Epoch::Data]`, not from here, so an established-state connection runs without
    // it. Key rotation / handshake completion will require it.
    pub(crate) crypto: Option<Box<dyn Session>>,
    /// Per-epoch crypto stream, `sent_with_keys`, and the connection-scoped any-path retransmit pool.
    pub(crate) spaces: [PacketSpace; 3],
    pub(crate) key_phase: bool,
    pub(crate) key_phase_size: u64,
    // pub(crate) prev_crypto / next_crypto / zero_rtt_crypto

    // --- application data (connection-scoped) ---
    // When `ConnCore::new` is built, call `streams.set_credit_on_receipt(Some(cap))` here so the
    // receive merge advances flow-control windows on buffered receipt (the multipath aggregation
    // gain). The shared `StreamsState` defaults to read-coupled, so this opt-in is what activates it.
    pub(crate) streams: StreamsState, // send buffers + connection flow control + credit-on-receipt
    pub(crate) datagrams: DatagramState,

    // --- scheduling (runs only in the coordinator pass) ---
    pub(crate) scheduler: Option<Box<dyn super::PacketScheduler>>,

    // --- ack frequency (connection-scoped negotiation) ---
    pub(crate) ack_frequency: AckFrequencyState,

    // --- path-id admission, abandon tombstones, connection-level timers ---
    pub(crate) local_max_path_id: PathId,
    pub(crate) rem_max_path_id: Option<PathId>,
    // pub(crate) abandoned_paths: AbandonedPaths,   // tombstone set (ArrayRangeSet, not Vec)
    pub(crate) conn_timers: TimerTable, // Idle / Close / KeyDiscard (per-path timers live on PathConn)
    /// Negotiated connection idle timeout (min of local/peer `max_idle_timeout`), or `None` if
    /// disabled. The Idle timer is armed at `now + max(idle_timeout, 3*PTO)`.
    pub(crate) idle_timeout: Option<Duration>,
    /// Whether the next ack-eliciting send may push the idle timer out. Set on authenticated
    /// receipt, consumed by one send, to debounce idle resets to once per round-trip.
    pub(crate) permit_idle_reset: bool,
    /// Whether a CONNECTION_CLOSE is owed: set on `close()` and on receiving a close from a path's
    /// remote, consumed by emitting one close packet (RFC 9000 §10.2.1 re-sends on each inbound).
    pub(crate) close: bool,

    // --- I/O channels to the endpoint / application ---
    /// Application-facing events drained by `Connection::poll` (Readable/Connected/DatagramReceived/…).
    pub(crate) events: VecDeque<Event>,
    /// Endpoint-facing events drained by `Connection::poll_endpoint_events` (CID needs, drained, …).
    pub(crate) endpoint_events: VecDeque<EndpointEventInner>,

    // --- misc connection-wide knobs ---
    pub(crate) spin: bool,
    pub(crate) dscp: Option<u8>,
}

impl ConnCore {
    // The coordinator's serial responsibilities live here; per-path passes only read.

    /// Pre-round key management: decide whether a key update is due and pre-cap how many packets
    /// each path may emit before hitting the key-phase / confidentiality limit. Moving this out of
    /// the per-packet builder is what lets per-path emit run without touching shared key state.
    pub(crate) fn plan_key_phase(&mut self, _now: Instant) {
        todo!("port: routine key rotation + per-path packet budget vs key_phase_size / RFC 9001 limit")
    }

    /// Connection-level flow-control credit advertised to the peer, advanced on buffered receipt
    /// up to the connection memory cap (the connection half of credit-on-receipt). Stream-level is
    /// handled in `streams`.
    pub(crate) fn connection_max_data(&self) -> VarInt {
        todo!("port: monotonic local_max_data from buffered receipt, not reads")
    }

    /// Re-arm (or stop) the connection idle timer. Armed at `now + max(idle_timeout, 3*pto_max)`
    /// (the RFC 9000 §10.1 floor of three PTOs); stopped while closed; a no-op if idle timeout is
    /// disabled. `pto_max` is the largest per-path PTO base plus the connection max-ack-delay.
    pub(crate) fn reset_idle_timeout(&mut self, now: Instant, pto_max: Duration) {
        use crate::conn::timer::{ConnTimer, Timer};
        let Some(idle_timeout) = self.idle_timeout else {
            return;
        };
        let at = if self.state.is_closed() {
            None
        } else {
            Some(now + std::cmp::max(idle_timeout, pto_max * 3))
        };
        self.conn_timers.set_or_stop(Timer::Conn(ConnTimer::Idle), at);
    }

    /// Slice 3b: re-pool the frames recovered from packets a path declared lost (returned by
    /// [`crate::conn::paths::PathState::detect_lost`]) onto the connection-level stream state
    /// and the any-path retransmit pool, so a later round re-sends them. (Lost stream data is
    /// re-queued to its `allowed_paths`; connection-scoped control returns to the pool.)
    pub(crate) fn apply_lost_frames(&mut self, lost: crate::conn::paths::LostFrames) {
        for frame in lost.stream_frames {
            self.streams.retransmit(frame);
        }
        for retransmits in lost.retransmits {
            self.spaces[Epoch::Data].requeue(retransmits);
        }
    }
}
