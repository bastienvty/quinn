//! Multipath-native connection (clean-slate rebuild of `crate::connection`).
//!
//! This module is the from-scratch successor to `crate::connection`. It keeps the per-path data
//! model that the old module got right (per-path packet-number spaces, per-path `PathData`,
//! `PathMap`/`PathId`, in-place migration) but replaces the single-`&mut Connection` execution
//! model with a **coordinator over shared state plus per-path units**:
//!
//! - [`ConnCore`] owns connection-shared state (keys, the any-path retransmit pool, stream
//!   buffers + connection flow control, the scheduler, connection-level timers).
//! - [`PathConn`] owns per-path state (PN space, congestion/RTT/pacing/anti-amp/MTUD, per-path
//!   timers, per-path send obligations).
//! - [`coordinator`] runs one send *round*: weight the paths, split the budget, reserve disjoint
//!   stream byte ranges, assign per-path obligations, then emit per path.
//! - [`recv`] runs the receive pipeline: per-path decode/ack/loss, then a serial merge into the
//!   shared stream state.
//!
//! Design: `docs/superpowers/specs/2026-06-05-mpquic-native-connection-rewrite-design.md`.
//!
//! Status: WIP. Declared in `lib.rs` (`mod conn;`) but not yet wired into the public API / endpoint;
//! it is built up beside the live `connection` module and swapped in once it reaches parity. The
//! 1-RTT data plane (coordinator send round, receive merge, per-path ACK/loss, credit-on-receipt,
//! two-path aggregation) is working and verified at established scope via `Connection::test_established`.
//! Integration follows the reuse-and-delegate plan: the live module keeps driving the handshake, and
//! a `from_established` handoff hands a pure 1-RTT connection to `conn` (handshake absorption last).

// ---------------------------------------------------------------------------------------------
// Reused leaf modules.
//
// These were correct in the old module and are carried over with at most mechanical changes
// (visibility widening, dropping the `&mut Connection` god-borrow in favor of `&mut PathConn` /
// `&ConnCore`). Port plan tracked here; each becomes a `mod` once moved in.
//
//   from crate::connection            role                              reuse
//   --------------------------------  --------------------------------  -------------------------
//   assembler.rs                      receive reassembly                as-is
//   send_buffer.rs                    per-stream send byte store         as-is (single authority)
//   spaces.rs (PacketNumberSpace)     per-path PN space                 keep PNS; drop torn half
//   paths.rs (PathData/PathMap/PathId) per-path net state + storage     as-is (move into PathConn)
//   mtud.rs pacing.rs delivery_rate.rs per-path transport               as-is
//   datagrams.rs                      datagram queues (per-path)        as-is
//   cid_state.rs                      per-path CID seq bookkeeping       as-is
//   ack_frequency.rs                  connection ack-frequency state     as-is (ConnCore)
//   timer.rs                          two-level timers                  split: conn vs PathConn
//   packet_crypto.rs                  header/AEAD helpers               as-is
//   stats.rs qlog.rs                  stats / qlog                     as-is
//   streams/*                         stream state machine + flow ctrl  as-is + reservation hook
//   transmit/builder.rs buffer.rs     packet/datagram serialization     as-is (clean already)
// ---------------------------------------------------------------------------------------------

mod coordinator;
mod core;
mod path_conn;
mod recv;
pub(crate) mod scheduler;
#[cfg(test)]
mod testing;

// Leaf modules migrated into `conn` (their eventual home). The live `connection` module re-exports
// each (`pub(crate) use crate::conn::<leaf>`) so it keeps compiling until its orchestration is
// deleted and this module is renamed to `connection`.
pub(crate) mod ack_frequency;
pub(crate) mod ack_recv_timestamp;
pub(crate) mod assembler;
pub(crate) mod cid_state;
pub(crate) mod datagrams;
pub(crate) mod delivery_rate;
pub(crate) mod mtud;
pub(crate) mod packet_crypto;
pub(crate) mod pacing;
pub(crate) mod paths;
pub(crate) mod qlog;
pub(crate) mod send_buffer;
pub(crate) mod spaces;
pub(crate) mod state;
pub(crate) mod stats;
pub(crate) mod streams;
pub(crate) mod transmit_buf;
#[cfg(feature = "bench")]
#[allow(unreachable_pub)]
pub mod timer;
#[cfg(not(feature = "bench"))]
pub(crate) mod timer;

pub(crate) use self::core::ConnCore;
pub(crate) use self::path_conn::PathConn;

/// The default packet scheduler for a connection. The coordinator weights paths to gate stream-draw,
/// so EVERY connection needs one (even single-path): `ProportionalFill` (spreads across paths for
/// aggregation) when multipath is negotiated, else `MinRtt` (weights the single ready path). Used by
/// the established handoff until the scheduler choice is threaded through `TransportConfig`.
pub(crate) fn default_scheduler(multipath: bool) -> Option<Box<dyn PacketScheduler>> {
    Some(if multipath {
        Box::new(self::scheduler::ProportionalFill)
    } else {
        Box::new(self::scheduler::MinRtt)
    })
}
pub(crate) use self::scheduler::{
    PacketScheduler, PacketSchedulerFactory, PathWeight, SchedulerPathInfo,
};

use self::paths::{PathId, PathMap};

// The migrated leaf modules reference these via `super::X` (they were written against the old
// `connection` module root); re-export them at the `conn` root so those paths resolve unchanged.
pub(crate) use self::delivery_rate::RateSampler;
pub(crate) use self::paths::{PathData, PathDataState, PathSpace, PathState};
pub(crate) use self::spaces::{PacketSpace, Retransmits, SendableFrames, SentPacket, ThinRetransmits};
pub(crate) use self::state::{Handshake, State, StateType};
pub(crate) use self::stats::PathStats;
pub(crate) use self::transmit_buf::TransmitBuf;

/// Reasons why a connection might be lost
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ConnectionError {
    /// The peer doesn't implement any supported version
    #[error("peer doesn't implement any supported version")]
    VersionMismatch,
    /// The peer violated the QUIC specification as understood by this implementation
    #[error(transparent)]
    TransportError(#[from] crate::TransportError),
    /// The peer's QUIC stack aborted the connection automatically
    #[error("aborted by peer: {0}")]
    ConnectionClosed(crate::frame::ConnectionClose),
    /// The peer closed the connection
    #[error("closed by peer: {0}")]
    ApplicationClosed(crate::frame::ApplicationClose),
    /// The peer is unable to continue processing this connection, usually due to having restarted
    #[error("reset by peer")]
    Reset,
    /// Communication with the peer has lapsed for longer than the negotiated idle timeout
    ///
    /// If neither side is sending keep-alives, a connection will time out after a long enough idle
    /// period even if the peer is still reachable. See also [`crate::TransportConfig::max_idle_timeout()`]
    /// and [`crate::TransportConfig::keep_alive_interval()`].
    #[error("timed out")]
    TimedOut,
    /// The local application closed the connection
    #[error("closed")]
    LocallyClosed,
    /// The connection could not be created because not enough of the CID space is available
    ///
    /// Try using longer connection IDs.
    #[error("CIDs exhausted")]
    CidsExhausted,
}

impl From<crate::frame::Close> for ConnectionError {
    fn from(x: crate::frame::Close) -> Self {
        use crate::frame::Close;
        match x {
            Close::Connection(reason) => Self::ConnectionClosed(reason),
            Close::Application(reason) => Self::ApplicationClosed(reason),
        }
    }
}

// For compatibility with API consumers
impl From<ConnectionError> for std::io::Error {
    fn from(x: ConnectionError) -> Self {
        use ConnectionError::*;
        use std::io;
        let kind = match x {
            TimedOut => io::ErrorKind::TimedOut,
            Reset => io::ErrorKind::ConnectionReset,
            ApplicationClosed(_) | ConnectionClosed(_) => io::ErrorKind::ConnectionAborted,
            TransportError(_) | VersionMismatch | LocallyClosed | CidsExhausted => {
                io::ErrorKind::Other
            }
        };
        Self::new(kind, x)
    }
}

/// Events of interest to the application
#[derive(Debug)]
pub enum Event {
    /// The connection's handshake data is ready
    HandshakeDataReady,
    /// The connection was successfully established
    Connected,
    /// The connection was lost
    ///
    /// Emitted if the peer closes the connection or an error is encountered.
    ConnectionLost {
        /// Reason that the connection was closed
        reason: crate::ConnectionError,
    },
    /// Stream events
    Stream(self::streams::StreamEvent),
    /// One or more application datagrams have been received
    DatagramReceived,
    /// One or more application datagrams have been sent after blocking
    DatagramsUnblocked,
    /// A path event occurred
    Path(self::paths::PathEvent),
}

/// `x - y`, clamped to zero when `y` is later than `x` (saturating instant subtraction).
pub(crate) fn instant_saturating_sub(
    x: crate::Instant,
    y: crate::Instant,
) -> std::time::Duration {
    if x > y {
        x - y
    } else {
        std::time::Duration::ZERO
    }
}

/// A multipath QUIC connection: a shared core plus a set of per-path units.
///
/// Replaces `crate::connection::Connection`. The public API surface (the methods `quinn` and the
/// endpoint call) is ported method-by-method onto this type; see the porting checklist below.
pub struct Connection {
    core: ConnCore,
    paths: PathMap<PathConn>,
    /// The send round currently being drained by `poll_transmit` (planned by the coordinator).
    plan: coordinator::SendPlan,
}

impl Connection {
    /// Borrow the shared core and the path map disjointly.
    ///
    /// This split is the whole point of the rebuild: the coordinator mutates `core` while holding
    /// `&mut PathConn`s that the borrow checker proves disjoint from it and from each other.
    #[inline]
    fn split(&mut self) -> (&mut ConnCore, &mut PathMap<PathConn>) {
        (&mut self.core, &mut self.paths)
    }

    /// Assemble a connection from an already-built core and path map (the established handoff entry
    /// point; `crate::connection::Connection::into_conn` builds the parts and calls this).
    pub(crate) fn from_parts(core: ConnCore, paths: PathMap<PathConn>) -> Self {
        Self {
            core,
            paths,
            plan: coordinator::SendPlan::default(),
        }
    }

    /// Re-arm timers after an established handoff: the connection idle timer and each path's
    /// loss-detection timer (the live connection's unified timer table is dropped at handoff, so
    /// these are re-derived against `now`).
    pub(crate) fn rearm_after_handoff(&mut self, now: crate::Instant) {
        let pto_max = self.pto_max();
        self.core.reset_idle_timeout(now, pto_max);
        let max_ack_delay = self.core.ack_frequency.max_ack_delay_for_pto();
        let closed = self.core.state.is_closed();
        for (_id, path) in self.paths.iter_mut() {
            let armed = path.state.arm_loss_detection(max_ack_delay, true, closed);
            path.timers
                .set_or_stop(crate::conn::timer::PathTimer::LossDetection, armed);
        }
    }

    /// Whether the connection is still completing its handshake. Under the staged integration the
    /// live `connection::Connection` owns the handshake and a handed-off `conn::Connection` is always
    /// established, so this is `false` for it today.
    pub fn is_handshaking(&self) -> bool {
        self.core.state.is_handshake()
    }

    /// Whether the connection has fully drained after closing and can be discarded.
    pub fn is_drained(&self) -> bool {
        self.core.state.is_drained()
    }

    /// Whether the connection is closing or draining (no longer usable by the application).
    pub fn is_closed(&self) -> bool {
        self.core.state.is_closed()
    }

    /// Return the next application-facing event, or `None`: queued connection events first, then
    /// stream events, then a terminal connection error. Mirrors `connection::Connection::poll`.
    pub fn poll(&mut self) -> Option<crate::conn::Event> {
        use crate::conn::Event;
        if let Some(event) = self.core.events.pop_front() {
            return Some(event);
        }
        if let Some(event) = self.core.streams.poll() {
            return Some(Event::Stream(event));
        }
        if let Some(reason) = self.core.state.take_error() {
            return Some(Event::ConnectionLost { reason });
        }
        None
    }

    /// Return the next endpoint-facing event, or `None`.
    #[must_use]
    pub fn poll_endpoint_events(&mut self) -> Option<crate::EndpointEvent> {
        self.core
            .endpoint_events
            .pop_front()
            .map(crate::EndpointEvent)
    }

    /// The earliest armed timeout across the connection-level timers and every path's timers, or
    /// `None` if nothing is armed. The split timer model means both stores must be folded.
    pub fn poll_timeout(&mut self) -> Option<crate::Instant> {
        let mut earliest = self.core.conn_timers.peek();
        for (_id, path) in self.paths.iter() {
            if let Some(t) = path.timers.peek() {
                earliest = Some(earliest.map_or(t, |e| e.min(t)));
            }
        }
        earliest
    }

    /// The largest per-path PTO base plus the connection max-ack-delay — the `pto_max` used to floor
    /// the idle timer at 3 PTOs (RFC 9000 §10.1).
    fn pto_max(&self) -> std::time::Duration {
        self.paths
            .iter()
            .filter_map(|(_, p)| p.state.pto_base())
            .max()
            .map(|b| b + self.core.ack_frequency.max_ack_delay_for_pto())
            .unwrap_or(std::time::Duration::ZERO)
    }

    /// Fire all timers that have expired by `now`. Drains BOTH the connection-level timer table and
    /// every path's timer table (the split model). Established scope: loss-detection and idle fire;
    /// other timers (pacing, path validation, close/key-discard, multipath path-idle) are stubbed.
    pub fn handle_timeout(&mut self, now: crate::Instant) {
        use crate::conn::timer::{ConnTimer, PathTimer, Timer};

        // Connection-level timers.
        while let Some((timer, _)) = self.core.conn_timers.expire_before(now) {
            match timer {
                Timer::Conn(ConnTimer::Idle) => self.idle_fire(),
                Timer::Conn(ConnTimer::Close) => self.close_fire(),
                Timer::Conn(_) => {} // KeyDiscard / KeepAlive — not ported this increment
                Timer::PerPath(..) => {} // conn keeps per-path timers on PathConn, not here
            }
        }

        // Per-path timers: collect the fired (path, timer) pairs first to avoid holding a path
        // borrow across the per-timer dispatch (which re-borrows the path + core via `split`).
        let mut fired = Vec::new();
        for (id, path) in self.paths.iter_mut() {
            while let Some((timer, _)) = path.timers.expire_before(now) {
                fired.push((id, timer));
            }
        }
        for (id, timer) in fired {
            match timer {
                PathTimer::LossDetection => self.on_loss_detection_timeout(id, now),
                _ => {} // Pacing / PathValidation / MaxAckDelay / KeepAlive / Idle / … — stubbed
            }
        }
    }

    /// Handle a fired per-path LossDetection timer: reorder-loss mode (`loss_time` set) runs
    /// `detect_lost` and re-pools the lost frames; otherwise PTO mode arms a tail-loss probe. The
    /// timer is then re-armed (`expire_before` already removed the slot).
    fn on_loss_detection_timeout(&mut self, path_id: PathId, now: crate::Instant) {
        let (core, paths) = self.split();
        let Some(path) = paths.get_mut(path_id) else {
            return;
        };
        let max_ack_delay = core.ack_frequency.max_ack_delay_for_pto();
        if path.state.loss_time().is_some() {
            let congestion_period = (path.state.pto_base().unwrap_or(std::time::Duration::ZERO)
                + max_ack_delay)
                * core.config.persistent_congestion_threshold;
            let lost = path.state.detect_lost(
                now,
                core.config.time_threshold,
                core.config.packet_threshold as u64,
                congestion_period,
                false,
            );
            core.apply_lost_frames(lost);
        } else {
            path.state.on_pto_fired();
        }
        let armed = path
            .state
            .arm_loss_detection(max_ack_delay, true, core.state.is_closed());
        path.timers
            .set_or_stop(crate::conn::timer::PathTimer::LossDetection, armed);
    }

    /// Silent idle-timeout close (RFC 9000 §10.1): straight to Drained with `TimedOut` (surfaced via
    /// `poll`), and tell the endpoint the connection drained.
    fn idle_fire(&mut self) {
        self.core.state.kill_timed_out();
        self.core
            .endpoint_events
            .push_back(crate::shared::EndpointEventInner::Drained);
    }

    /// The close (drain) timer expired: move to the terminal Drained state and notify the endpoint.
    fn close_fire(&mut self) {
        self.core.state.drain();
        self.core
            .endpoint_events
            .push_back(crate::shared::EndpointEventInner::Drained);
    }

    /// Close the connection with an application error code and reason (RFC 9000 §10.2): transition
    /// to the closed state, stop the normal timers, arm the close (drain) timer, and queue a
    /// CONNECTION_CLOSE for the next `poll_transmit`.
    pub fn close(&mut self, now: crate::Instant, error_code: crate::VarInt, reason: bytes::Bytes) {
        use crate::conn::timer::{ConnTimer, Timer};
        if self.core.state.is_closed() {
            return;
        }
        let close_at = now + self.pto_max() * 3;
        self.core
            .state
            .close_locally(crate::ApplicationClose { error_code, reason });
        // Stop all normal timers; arm the close timer (the drain window).
        self.core.conn_timers.clear();
        for (_id, path) in self.paths.iter_mut() {
            path.timers.clear();
        }
        self.core
            .conn_timers
            .set(Timer::Conn(ConnTimer::Close), close_at);
        self.core.close = true;
    }
}

// Public API port checklist (from crate::connection::Connection) — port onto `Connection` above,
// routing send through `coordinator` and receive through `recv`:
//   constructor: new
//   drive:       poll, poll_transmit, poll_timeout, poll_endpoint_events
//   io in:       handle_event, handle_timeout
//   streams:     streams, recv_stream, send_stream, accept, open
//   datagrams:   datagrams (send/recv)
//   paths:       open_path, close_path, set_path_status, path_status, remote_path_status,
//                path_stats, rtt, set_path_dscp/path_dscp, local/remote address
//   lifecycle:   close, is_handshaking, is_drained, ...
//   misc:        ping/ping_on_path, immediate_ack, stats

#[cfg(test)]
impl Connection {
    /// Assemble an established, single-path connection for integration tests: 1-RTT identity keys on
    /// the Data space, one active path, no handshake (`crypto: None`). `credit_on_receipt` enables
    /// credit-on-receipt flow control with the given per-stream cap. This stands in for the
    /// not-yet-ported `Connection::new` so the send/receive orchestration can run end-to-end.
    fn test_established(side: crate::Side, credit_on_receipt: Option<u64>) -> Self {
        use std::sync::Arc;
        use std::time::Duration;

        use rand::SeedableRng;

        use crate::conn::ack_frequency::AckFrequencyState;
        use crate::conn::datagrams::DatagramState;
        use crate::conn::paths::PathState;
        use crate::conn::spaces::PacketSpace;
        use crate::conn::timer::{PathTimerTable, TimerTable};
        use crate::conn::{State, streams::StreamsState};
        use crate::{TransportConfig, VarInt};

        let mut data_space = PacketSpace::new();
        data_space.install_keys(self::testing::identity_keys());
        let spaces = [PacketSpace::new(), PacketSpace::new(), data_space];

        let mut streams = StreamsState::new(
            side,
            128u32.into(),         // max_remote_uni
            128u32.into(),         // max_remote_bi
            1024 * 1024,           // send_window
            VarInt::MAX,           // receive_window (per-stream cap only)
            (64 * 1024u32).into(), // stream_receive_window (small, to exercise thresholds)
        );
        streams.set_credit_on_receipt(credit_on_receipt);
        // Grant generous peer-side send limits (in lieu of a handshake) so the test can open and
        // write streams.
        streams.grant_send_limits(1 << 20, 128, 1 << 20);

        let core = ConnCore {
            side,
            state: State::established(),
            config: Arc::new(TransportConfig::default()),
            version: 1,
            rng: rand::rngs::StdRng::seed_from_u64(0xC0FFEE),
            crypto: None,
            spaces,
            key_phase: false,
            key_phase_size: 1 << 30,
            streams,
            datagrams: DatagramState::default(),
            scheduler: Some(Box::new(self::scheduler::MinRtt)),
            ack_frequency: AckFrequencyState::new(Duration::from_millis(25)),
            local_max_path_id: PathId::INITIAL,
            rem_max_path_id: None,
            conn_timers: TimerTable::default(),
            spin: false,
            dscp: None,
            events: Default::default(),
            endpoint_events: Default::default(),
            idle_timeout: None,
            permit_idle_reset: false,
            close: false,
        };
        let path = PathConn {
            id: PathId::INITIAL,
            state: PathState::active_test_path(),
            timers: PathTimerTable::default(),
        };
        Connection {
            core,
            paths: PathMap::Single(path),
            plan: coordinator::SendPlan::default(),
        }
    }

    /// Like [`Self::test_established`] but with TWO active paths (INITIAL and PathId 1) and the
    /// `ProportionalFill` scheduler, so the coordinator splits a stream across both paths — the
    /// fixture for the bandwidth-aggregation test.
    fn test_established_multipath(side: crate::Side, credit_on_receipt: Option<u64>) -> Self {
        use std::sync::Arc;
        use std::time::Duration;

        use rand::SeedableRng;

        use crate::conn::ack_frequency::AckFrequencyState;
        use crate::conn::datagrams::DatagramState;
        use crate::conn::paths::PathState;
        use crate::conn::spaces::PacketSpace;
        use crate::conn::timer::{PathTimerTable, TimerTable};
        use crate::conn::{State, streams::StreamsState};
        use crate::{TransportConfig, VarInt};

        let path1 = PathId::INITIAL.next().unwrap();

        let mut data_space = PacketSpace::new();
        data_space.install_keys(self::testing::identity_keys());
        let spaces = [PacketSpace::new(), PacketSpace::new(), data_space];

        let mut streams = StreamsState::new(
            side,
            128u32.into(),
            128u32.into(),
            1024 * 1024,
            VarInt::MAX,
            (1024 * 1024u32).into(), // larger per-stream window so a multi-path transfer fits
        );
        streams.set_credit_on_receipt(credit_on_receipt);
        streams.grant_send_limits(8 << 20, 128, 8 << 20);
        // Per-path send-pending queues so a written stream is offered to (and split across) both paths.
        streams.init_multipath_pending(&[PathId::INITIAL, path1]);

        let core = ConnCore {
            side,
            state: State::established(),
            config: Arc::new(TransportConfig::default()),
            version: 1,
            rng: rand::rngs::StdRng::seed_from_u64(0xC0FFEE),
            crypto: None,
            spaces,
            key_phase: false,
            key_phase_size: 1 << 30,
            streams,
            datagrams: DatagramState::default(),
            scheduler: Some(Box::new(self::scheduler::ProportionalFill)),
            ack_frequency: AckFrequencyState::new(Duration::from_millis(25)),
            local_max_path_id: path1,
            rem_max_path_id: Some(path1),
            conn_timers: TimerTable::default(),
            spin: false,
            dscp: None,
            events: Default::default(),
            endpoint_events: Default::default(),
            idle_timeout: None,
            permit_idle_reset: false,
            close: false,
        };
        let paths = PathMap::Multi {
            inner: vec![
                Some(PathConn {
                    id: PathId::INITIAL,
                    state: PathState::active_test_path_for(PathId::INITIAL),
                    timers: PathTimerTable::default(),
                }),
                Some(PathConn {
                    id: path1,
                    state: PathState::active_test_path_for(path1),
                    timers: PathTimerTable::default(),
                }),
            ],
            len: 2,
        };
        Connection {
            core,
            paths,
            plan: coordinator::SendPlan::default(),
        }
    }

    /// Open a stream (test stream API over the shared `StreamsState`, pending the real port).
    pub(crate) fn open(&mut self, dir: crate::Dir) -> Option<crate::StreamId> {
        crate::conn::streams::Streams::new(&mut self.core.streams, &self.core.state).open(dir)
    }

    /// Write to a send stream, returning bytes accepted.
    pub(crate) fn write_stream(
        &mut self,
        id: crate::StreamId,
        data: &[u8],
    ) -> Result<usize, crate::conn::streams::WriteError> {
        let core = &mut self.core;
        crate::conn::streams::SendStream::new(
            id,
            &mut core.streams,
            &mut core.spaces[crate::packet::Epoch::Data].pending,
            &core.state,
        )
        .write(data)
    }

    /// Drain all readable bytes from a recv stream (ordered).
    pub(crate) fn read_stream(&mut self, id: crate::StreamId) -> Vec<u8> {
        let core = &mut self.core;
        let mut rs = crate::conn::streams::RecvStream::new(
            id,
            &mut core.streams,
            &mut core.spaces[crate::packet::Epoch::Data].pending,
        );
        let mut out = Vec::new();
        let mut chunks = rs.read(true).expect("stream readable");
        // Read all currently-available contiguous data; `Blocked` means nothing more is buffered
        // right now (not an error), `None` means the stream finished.
        while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
            out.extend_from_slice(&chunk.bytes);
        }
        let _ = chunks.finalize();
        out
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::time::Duration;

    use bytes::Bytes;

    use super::*;
    use crate::conn::paths::PathId;
    use crate::{Instant, Side};

    /// Emit one datagram from `conn` and drain the rest of the round (so the next call re-plans),
    /// returning the on-the-wire bytes of the emitted packet.
    fn emit_one(conn: &mut Connection, now: Instant) -> Vec<u8> {
        let max_dg = NonZeroUsize::new(1).unwrap();
        let mut buf = Vec::new();
        let transmit = conn
            .poll_transmit(now, max_dg, &mut buf)
            .expect("a datagram to emit");
        let out = buf[..transmit.size].to_vec();
        // Drain the round to None so the plan resets for the next round.
        while conn
            .poll_transmit(now, max_dg, &mut Vec::new())
            .is_some()
        {}
        out
    }

    // The whole send/receive machine runs end-to-end at Connection scope through the real
    // coordinator (`poll_transmit`) and receive pipeline (`handle_datagrams`): client emits two
    // PING packets, server records them and emits an ACK, client's ACK processing frees its
    // in-flight bytes — all via the assembled orchestration, not the leaf helpers.
    #[test]
    fn connection_ack_loop_via_orchestration() {
        const CAP: u64 = 4 * 1024 * 1024;
        let mut client = Connection::test_established(Side::Client, Some(CAP));
        let mut server = Connection::test_established(Side::Server, Some(CAP));
        let now = Instant::now();

        // Client emits two ack-eliciting PING packets; deliver each to the server.
        for _ in 0..2 {
            client
                .paths
                .get_mut(PathId::INITIAL)
                .unwrap()
                .state
                .request_ping();
            let pkt = emit_one(&mut client, now);
            server
                .handle_datagrams(vec![(PathId::INITIAL, now, Bytes::from(pkt))])
                .expect("server processes the PING packet");
        }
        let in_flight = client
            .paths
            .get(PathId::INITIAL)
            .unwrap()
            .state
            .in_flight_bytes();
        assert!(in_flight > 0, "the client's PINGs are in flight");

        // After two ack-eliciting packets the server owes an immediate ACK; it emits one.
        let later = now + Duration::from_millis(10);
        let ack_pkt = emit_one(&mut server, later);
        client
            .handle_datagrams(vec![(PathId::INITIAL, later, Bytes::from(ack_pkt))])
            .expect("client processes the ACK");

        assert_eq!(
            client
                .paths
                .get(PathId::INITIAL)
                .unwrap()
                .state
                .in_flight_bytes(),
            0,
            "the server's ACK frees the client's in-flight bytes"
        );
    }

    // Stream data flows client -> server through the real coordinator (which draws STREAM frames
    // from the send buffer) and the receive pipeline (which reassembles into the shared stream
    // state): the client opens a uni stream, writes a payload, and the server reads the same bytes.
    #[test]
    fn connection_stream_data_flows_via_orchestration() {
        const CAP: u64 = 4 * 1024 * 1024;
        let mut client = Connection::test_established(Side::Client, Some(CAP));
        let mut server = Connection::test_established(Side::Server, Some(CAP));
        let now = Instant::now();

        let payload: Vec<u8> = (0..4096).map(|i| i as u8).collect();
        let id = client.open(crate::Dir::Uni).expect("client opens a uni stream");
        let n = client.write_stream(id, &payload).expect("write succeeds");
        assert_eq!(n, payload.len(), "the whole payload is buffered");

        // Drain all of the client's send round(s) into the server.
        let max_dg = NonZeroUsize::new(4).unwrap();
        loop {
            let mut buf = Vec::new();
            let Some(transmit) = client.poll_transmit(now, max_dg, &mut buf) else {
                break;
            };
            let bytes = Bytes::from(buf[..transmit.size].to_vec());
            server
                .handle_datagrams(vec![(PathId::INITIAL, now, bytes)])
                .expect("server processes the stream packet");
        }

        // The server opened the peer stream and reassembled the exact bytes.
        let mut opened = false;
        while let Some(ev) = server.core.streams.poll() {
            if matches!(ev, crate::StreamEvent::Opened { dir: crate::Dir::Uni }) {
                opened = true;
            }
        }
        assert!(opened, "server observed the new peer uni stream");
        assert_eq!(
            server.read_stream(id),
            payload,
            "server reassembles the exact stream payload the client sent"
        );
    }

    /// Drain `from`'s pending datagrams into `to`, also returning them as raw bytes.
    fn pump(from: &mut Connection, to: &mut Connection, now: Instant) -> Vec<Vec<u8>> {
        let max_dg = NonZeroUsize::new(4).unwrap();
        let mut pkts = Vec::new();
        loop {
            let mut buf = Vec::new();
            let Some(t) = from.poll_transmit(now, max_dg, &mut buf) else {
                break;
            };
            let pkt = buf[..t.size].to_vec();
            to.handle_datagrams(vec![(PathId::INITIAL, now, Bytes::from(pkt.clone()))])
                .expect("peer processes datagram");
            pkts.push(pkt);
        }
        pkts
    }

    /// Whether any of `pkts` carries a MAX_STREAM_DATA frame (decoded with identity keys).
    fn any_max_stream_data(pkts: &[Vec<u8>]) -> bool {
        use super::path_conn::decode_short_packet;
        use crate::frame::{self, Frame};
        let keys = super::testing::identity_keys();
        for pkt in pkts {
            let Some((_pn, payload)) =
                decode_short_packet(bytes::BytesMut::from(&pkt[..]), &keys, 8, None, u64::MAX >> 1)
            else {
                continue;
            };
            let iter = frame::Iter::new(
                payload.freeze(),
                #[cfg(feature = "recv-ts")]
                false,
            )
            .expect("payload parses");
            for f in iter {
                if let Ok(Frame::MaxStreamData(_)) = f {
                    return true;
                }
            }
        }
        false
    }

    // Credit-on-receipt makes it onto the wire: the client writes enough that buffered receipt
    // advances the server's per-stream window past its emission threshold, so the server emits a
    // MAX_STREAM_DATA WITHOUT the application having read anything — the advertised window is driven
    // by receipt, not reads.
    #[test]
    fn connection_credit_on_receipt_emits_max_stream_data() {
        const CAP: u64 = 4 * 1024 * 1024;
        let mut client = Connection::test_established(Side::Client, Some(CAP));
        let mut server = Connection::test_established(Side::Server, Some(CAP));
        let now = Instant::now();

        // 16 KiB > the 64 KiB/8 = 8 KiB per-stream MAX_STREAM_DATA emission threshold.
        let payload = vec![7u8; 16 * 1024];
        let id = client.open(crate::Dir::Uni).expect("open uni stream");
        client.write_stream(id, &payload).expect("write");

        // Deliver all the stream data to the server (which never reads it).
        pump(&mut client, &mut server, now);

        // The server now owes a stream-window update purely from buffered receipt; it emits one.
        let server_pkts = pump(&mut server, &mut client, now);
        assert!(
            any_max_stream_data(&server_pkts),
            "server advertises MAX_STREAM_DATA from credit-on-receipt without the app reading"
        );
    }

    // The drive surface (is_*, poll, poll_endpoint_events) reports established state and surfaces
    // received stream activity, mirroring the live Connection's poll loop.
    #[test]
    fn connection_drive_surface_reports_events() {
        let mut client = Connection::test_established(Side::Client, None);
        let mut server = Connection::test_established(Side::Server, None);
        let now = Instant::now();

        assert!(!server.is_handshaking(), "the established fixture is not handshaking");
        assert!(!server.is_drained());
        assert!(!server.is_closed());
        assert!(server.poll().is_none(), "no events before any traffic");
        assert!(server.poll_endpoint_events().is_none());

        let id = client.open(crate::Dir::Uni).expect("open uni stream");
        client.write_stream(id, b"drive surface check").expect("write");
        pump(&mut client, &mut server, now);

        let mut saw_stream_event = false;
        while let Some(ev) = server.poll() {
            if matches!(ev, crate::conn::Event::Stream(_)) {
                saw_stream_event = true;
            }
        }
        assert!(
            saw_stream_event,
            "poll() surfaces the received stream as an Event::Stream"
        );
        assert!(
            server.poll_endpoint_events().is_none(),
            "no endpoint events in this fixture"
        );
    }

    // An ack-eliciting send arms the per-path loss-detection timer (PTO mode).
    #[test]
    fn loss_timer_armed_on_ack_eliciting_send() {
        let mut conn = Connection::test_established(Side::Client, None);
        let now = Instant::now();
        conn.paths
            .get_mut(PathId::INITIAL)
            .unwrap()
            .state
            .request_ping();
        let _ = conn
            .poll_transmit(now, NonZeroUsize::new(1).unwrap(), &mut Vec::new())
            .expect("a PING packet");
        let armed = conn.paths.get(PathId::INITIAL).unwrap().timers.peek();
        assert!(armed.is_some(), "loss-detection timer armed after the send");
        assert!(armed.unwrap() > now, "the PTO deadline is in the future");
    }

    // Firing the PTO arms a tail-loss probe, which the next send emits as a PING.
    #[test]
    fn pto_fire_emits_loss_probe() {
        use super::path_conn::decode_short_packet;
        let mut conn = Connection::test_established(Side::Client, None);
        let now = Instant::now();
        conn.paths
            .get_mut(PathId::INITIAL)
            .unwrap()
            .state
            .request_ping();
        let _ = conn
            .poll_transmit(now, NonZeroUsize::new(1).unwrap(), &mut Vec::new())
            .expect("a PING packet");
        let deadline = conn.poll_timeout().expect("loss timer armed");

        conn.handle_timeout(deadline);
        assert!(
            conn.paths
                .get(PathId::INITIAL)
                .unwrap()
                .state
                .send_obligations()
                .1,
            "PTO fire owes a loss probe"
        );

        // The next send emits the probe (a PING).
        let mut buf = Vec::new();
        let t = conn
            .poll_transmit(deadline, NonZeroUsize::new(1).unwrap(), &mut buf)
            .expect("a probe packet");
        let keys = super::testing::identity_keys();
        let (_, payload) =
            decode_short_packet(bytes::BytesMut::from(&buf[..t.size]), &keys, 8, None, u64::MAX >> 1)
                .expect("decode probe");
        let saw_ping = crate::frame::Iter::new(
            payload.freeze(),
            #[cfg(feature = "recv-ts")]
            false,
        )
        .unwrap()
        .any(|f| matches!(f, Ok(crate::frame::Frame::Ping)));
        assert!(saw_ping, "the PTO probe carries a PING");
    }

    // The connection idle timer, armed on authenticated receipt, fires a silent TimedOut close.
    #[test]
    fn idle_timer_fires_timed_out() {
        let mut client = Connection::test_established(Side::Client, None);
        let mut server = Connection::test_established(Side::Server, None);
        server.core.idle_timeout = Some(Duration::from_millis(50));
        let now = Instant::now();

        let id = client.open(crate::Dir::Uni).expect("open uni stream");
        client.write_stream(id, b"keepalive probe").expect("write");
        pump(&mut client, &mut server, now);

        let deadline = server.poll_timeout().expect("idle timer armed on receive");
        server.handle_timeout(deadline);

        assert!(server.is_drained(), "idle timeout drains the connection");
        // poll() yields the received stream's events first; the terminal error follows.
        let mut saw_timed_out = false;
        while let Some(ev) = server.poll() {
            if matches!(
                ev,
                crate::conn::Event::ConnectionLost {
                    reason: crate::ConnectionError::TimedOut
                }
            ) {
                saw_timed_out = true;
            }
        }
        assert!(saw_timed_out, "idle timeout surfaces as ConnectionLost(TimedOut)");
        assert!(
            server.poll_endpoint_events().is_some(),
            "the endpoint is told the connection drained"
        );
    }

    // close() enters the closed state, emits exactly one CONNECTION_CLOSE, then goes silent; the
    // close timer firing drains the connection and notifies the endpoint.
    #[test]
    fn close_emits_connection_close_then_drains() {
        use super::path_conn::decode_short_packet;
        let mut conn = Connection::test_established(Side::Client, None);
        let now = Instant::now();

        conn.close(now, crate::VarInt::from_u32(0), bytes::Bytes::from_static(b"bye"));
        assert!(conn.is_closed(), "close() enters the closed state");

        let mut buf = Vec::new();
        let t = conn
            .poll_transmit(now, NonZeroUsize::new(1).unwrap(), &mut buf)
            .expect("a CONNECTION_CLOSE packet");
        let keys = super::testing::identity_keys();
        let (_, payload) =
            decode_short_packet(bytes::BytesMut::from(&buf[..t.size]), &keys, 8, None, u64::MAX >> 1)
                .expect("decode close packet");
        let saw_close = crate::frame::Iter::new(
            payload.freeze(),
            #[cfg(feature = "recv-ts")]
            false,
        )
        .unwrap()
        .any(|f| matches!(f, Ok(crate::frame::Frame::Close(_))));
        assert!(saw_close, "the packet carries a CONNECTION_CLOSE");
        assert!(
            conn.poll_transmit(now, NonZeroUsize::new(1).unwrap(), &mut Vec::new())
                .is_none(),
            "silent after a single close"
        );

        let deadline = conn.poll_timeout().expect("close timer armed");
        conn.handle_timeout(deadline);
        assert!(conn.is_drained(), "close timer firing drains the connection");
        assert!(
            conn.poll_endpoint_events().is_some(),
            "the endpoint is told the connection drained"
        );
    }

    // poll_timeout folds the connection-level timers and every path's timers, returning the earliest.
    #[test]
    fn poll_timeout_folds_connection_and_path_timers() {
        use super::timer::PathTimer;
        let mut conn = Connection::test_established_multipath(Side::Client, None);
        let path1 = PathId::INITIAL.next().unwrap();
        let now = Instant::now();
        assert!(conn.poll_timeout().is_none(), "no timers armed initially");

        let later = now + Duration::from_millis(100);
        let earlier = now + Duration::from_millis(40);
        conn.paths
            .get_mut(PathId::INITIAL)
            .unwrap()
            .timers
            .set(PathTimer::LossDetection, later);
        conn.paths
            .get_mut(path1)
            .unwrap()
            .timers
            .set(PathTimer::Idle, earlier);
        assert_eq!(
            conn.poll_timeout(),
            Some(earlier),
            "poll_timeout returns the earliest armed timer across all paths"
        );
    }

    // The payoff: a single stream's bytes are split across TWO paths by the coordinator and
    // reassembled in order by the receiver — bandwidth aggregation over the assembled connection.
    #[test]
    fn connection_aggregates_stream_across_two_paths() {
        const CAP: u64 = 8 * 1024 * 1024;
        let mut client = Connection::test_established_multipath(Side::Client, Some(CAP));
        let mut server = Connection::test_established_multipath(Side::Server, Some(CAP));
        let now = Instant::now();
        let path1 = PathId::INITIAL.next().unwrap();

        let payload: Vec<u8> = (0..(32 * 1024)).map(|i| i as u8).collect();
        let id = client.open(crate::Dir::Uni).expect("open uni stream");
        client.write_stream(id, &payload).expect("write");

        // Drive BOTH directions until the transfer drains: client sends stream data (which is
        // congestion-limited), the server ACKs, the ACKs reopen the client's window, repeat. Each
        // datagram is delivered on the path it was actually sent on; we count client→server data
        // datagrams per path.
        let max_dg = NonZeroUsize::new(4).unwrap();
        let mut on_path0 = 0usize;
        let mut on_path1 = 0usize;
        for _ in 0..1000 {
            let mut progress = false;
            // client -> server (stream data)
            loop {
                let mut buf = Vec::new();
                let Some(t) = client.poll_transmit(now, max_dg, &mut buf) else {
                    break;
                };
                if t.path_id == PathId::INITIAL {
                    on_path0 += 1;
                } else if t.path_id == path1 {
                    on_path1 += 1;
                }
                server
                    .handle_datagrams(vec![(t.path_id, now, Bytes::from(buf[..t.size].to_vec()))])
                    .expect("server processes datagram");
                progress = true;
            }
            // server -> client (ACKs, freeing the client's in-flight window)
            loop {
                let mut buf = Vec::new();
                let Some(t) = server.poll_transmit(now, max_dg, &mut buf) else {
                    break;
                };
                client
                    .handle_datagrams(vec![(t.path_id, now, Bytes::from(buf[..t.size].to_vec()))])
                    .expect("client processes ACK");
                progress = true;
            }
            if !progress {
                break;
            }
        }

        assert!(on_path0 > 0, "the stream used path 0");
        assert!(on_path1 > 0, "the stream used path 1 (aggregation)");
        assert_eq!(
            server.read_stream(id),
            payload,
            "server reassembles the full stream in order from both paths"
        );
    }
}
