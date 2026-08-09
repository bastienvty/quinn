use std::{
    cmp, collections::VecDeque, convert::TryFrom, fmt, io, mem, net::SocketAddr, num::NonZeroUsize,
    sync::Arc,
};

use bytes::{Bytes, BytesMut};
use rand::{Rng, SeedableRng, rngs::StdRng};

use thiserror::Error;
use tracing::{debug, error, trace, trace_span, warn};

use crate::{
    Dir, Duration, EndpointConfig, FourTuple, Frame, FrameType, Instant, MAX_CID_SIZE,
    MAX_STREAM_COUNT, Side, StreamId, TIMER_GRANULARITY, TokenStore, TransportError,
    TransportErrorCode, VarInt,
    cid_generator::ConnectionIdGenerator,
    cid_queue::CidQueue,
    config::{PathConfig, ServerConfig, TransportConfig},
    crypto::{self, Keys},
    frame::{
        self, Ack, ApplicationClose, Close, ConnectionClose, Crypto, FrameStruct, MaybeFrame,
        PathStatus,
    },
    packet::{
        EncryptionLevel, FixedLengthConnectionIdParser, Header, InitialHeader, InitialPacket,
        LongType, Packet, PacketNumber, PartialDecode, Space,
    },
    range_set::ArrayRangeSet,
    scheduler::PacketScheduler,
    shared::{
        ConnectionEvent, ConnectionEventInner, ConnectionId, DatagramConnectionEvent, EcnCodepoint,
        EndpointEvent, EndpointEventInner,
    },
    token::ResetToken,
    transport_parameters::TransportParameters,
};

mod ack_frequency;
use ack_frequency::AckFrequencyState;

#[cfg(feature = "recv-ts")]
pub(crate) mod ack_recv_timestamp;

mod assembler;
pub use assembler::Chunk;

mod datagrams;
use datagrams::DatagramState;
pub use datagrams::{Datagrams, SendDatagramError};

mod packet_crypto;
use packet_crypto::CryptoState;

mod paths;
use paths::{AbandonedPaths, CidState, PacketState, PathData, PathDataState, PathMap, PathState};
pub use paths::{
    ClosePathError, MaxPathIdError, Path, PathError, PathEvent, PathId, PathStatusType,
    RateSampler, RttEstimator,
};

pub(crate) mod qlog;

mod scheduler_view;
pub use scheduler_view::{DatagramQueueView, PathView, PathsView, PendingStreamView};

mod send_buffer;

mod spaces;
#[cfg(fuzzing)]
pub use spaces::Retransmits;
#[cfg(not(fuzzing))]
use spaces::{
    PacketNumberSpace, PacketSpace, Retransmits, SendableFrames, SentPacket, SpaceId,
    ThinRetransmits,
};

mod state;
#[cfg(fuzzing)]
pub use state::State;
#[cfg(not(fuzzing))]
pub(crate) use state::State;
use state::{Handshake, StateType};

mod stats;
pub use stats::{ConnectionStats, FrameStats, PathStats, UdpStats};

mod steering;
use steering::Steering;
pub use steering::{GroupError, GroupEvent, GroupId, Groups};

mod streams;
#[cfg(fuzzing)]
pub use streams::StreamsState;
#[cfg(not(fuzzing))]
pub(super) use streams::StreamsState;
pub use streams::{
    Chunks, ClosedStream, FinishError, ReadError, ReadableError, RecvStream, SendStream,
    ShouldTransmit, StreamEvent, Streams, WriteError, Written,
};

#[cfg(feature = "bench")]
#[allow(unreachable_pub)]
pub mod timer;
#[cfg(not(feature = "bench"))]
mod timer;
use timer::{BaseTimer, ConnTimer, Timer, TimerTable, TrafficTimer};

mod transmit;
pub use transmit::Transmitter;
use transmit::{PacketBuilder, TransmitPhase};

/// Protocol state and logic for a single QUIC connection
///
/// Objects of this type receive [`ConnectionEvent`]s and emit [`EndpointEvent`]s and application
/// [`Event`]s to make progress. To handle timeouts, a `Connection` returns timer updates and
/// expects timeouts through various methods. A number of simple getter methods are exposed
/// to allow callers to inspect some of the connection state.
///
/// `Connection` has roughly 4 types of methods:
///
/// - A. Simple getters, taking `&self`
/// - B. Handlers for incoming events from the network or system, named `handle_*`.
/// - C. State machine mutators, for incoming commands from the application. For convenience we
///   refer to this as "performing I/O" below, however as per the design of this library none of the
///   functions actually perform system-level I/O. For example, [`read`](RecvStream::read) and
///   [`write`](SendStream::write), but also things like [`reset`](SendStream::reset).
/// - D. Polling functions for outgoing events or actions for the caller to
///   take, named `poll_*`.
///
/// The simplest way to use this API correctly is to call (B) and (C) whenever
/// appropriate, then after each of those calls, as soon as feasible call all
/// polling methods (D) and deal with their outputs appropriately, e.g. by
/// passing it to the application or by making a system-level I/O call. You
/// should call the polling functions in this order:
///
/// 1. [`poll_transmit`](Self::poll_transmit)
/// 2. [`poll_timeout`](Self::poll_timeout)
/// 3. [`poll_endpoint_events`](Self::poll_endpoint_events)
/// 4. [`poll`](Self::poll)
///
/// Currently the only actual dependency is from (2) to (1), however additional
/// dependencies may be added in future, so the above order is recommended.
///
/// (A) may be called whenever desired.
///
/// Care should be made to ensure that the input events represent monotonically
/// increasing time. Specifically, calling [`handle_timeout`](Self::handle_timeout)
/// with events of the same [`Instant`] may be interleaved in any order with a
/// call to [`handle_event`](Self::handle_event) at that same instant; however
/// events or timeouts with different instants must not be interleaved.
pub struct Connection {
    endpoint_config: Arc<EndpointConfig>,
    config: Arc<TransportConfig>,
    rng: StdRng,
    /// Transport parameters set by the peer
    peer_params: TransportParameters,
    /// Whether MTU detection is supported in this environment
    allow_mtud: bool,
    /// Whether the spin bit is in use for this connection
    spin_enabled: bool,
    /// Negotiated idle timeout
    idle_timeout: Option<Duration>,

    crypto: CryptoState,
    handshake: HandshakeState,
    paths: PathMap<PathState>,
    state: State,
    side: ConnectionSide,
    /// Outgoing spin bit state
    spin: bool,
    timers: TimerTable,
    streams: StreamsState,
    /// State of the unreliable datagram extension
    datagrams: DatagramState,
    //
    // ACK frequency
    //
    ack_frequency: AckFrequencyState,

    events: VecDeque<Event>,
    endpoint_events: VecDeque<EndpointEventInner>,

    /// Connection-wide packet space state (MPNS), indexed by [Space]
    spaces: [PacketSpace; 3],
    /// Highest usable packet space
    highest_space: Space,
    /// Whether the idle timer should be reset the next time an ack-eliciting packet is transmitted.
    permit_idle_reset: bool,
    /// Number of packets received which could not be authenticated
    authentication_failures: u64,
    close: bool,
    /// Connection level statistics
    stats: ConnectionStats,
    /// QUIC version used for the connection.
    version: u32,
    /// DSCP value used by the connection
    dscp: Option<u8>,

    //
    // Congestion Control
    //
    /// Number of packets authenticated
    total_authed_packets: u64,

    //
    // MPQUIC
    //
    /// Packet scheduling algorithm to use if multipath is enabled.
    ///
    /// The scheduler is used and polled for each transmission opportunity, and is expected
    /// to return a [`PathId`] to send on. If not set, the first path will be used for all transmissions.
    packet_scheduler: Option<Box<dyn PacketScheduler>>,
    /// Maximum [`PathId`] advertised by this endpoint
    local_max_path_id: PathId,
    /// Maximum [`PathId`] advertised by the peer
    rem_max_path_id: PathId,
    /// Path IDs that have been closed or are in the process of being closed, by either side
    abandoned_paths: AbandonedPaths,
    /// The steering groups pinning traffic to candidate paths
    ///
    /// The registry the per-payload queue columns (streams, datagrams) are keyed by.
    steering: Steering,
}

impl Connection {
    pub(crate) fn new(
        endpoint_config: Arc<EndpointConfig>,
        config: Arc<TransportConfig>,
        init_cid: ConnectionId,
        loc_cid: ConnectionId,
        rem_cid: ConnectionId,
        addresses: FourTuple,
        crypto: Box<dyn crypto::Session>,
        cid_gen: &dyn ConnectionIdGenerator,
        now: Instant,
        version: u32,
        allow_mtud: bool,
        rng_seed: [u8; 32],
        side_args: SideArgs,
        dscp: Option<u8>,
    ) -> Self {
        let pref_addr_cid = side_args.pref_addr_cid();
        let path_validated = side_args.path_validated();
        let connection_side = ConnectionSide::from(side_args);
        let side = connection_side.side();
        let mut rng = StdRng::from_seed(rng_seed);
        let local_cid = CidState::new(
            cid_gen.cid_len(),
            cid_gen.cid_lifetime(),
            now,
            if pref_addr_cid.is_some() { 2 } else { 1 },
        );
        let initial_path_id = PathId::INITIAL;
        let data = PathData::new(
            addresses,
            allow_mtud,
            None,
            0,
            now,
            config.path_config.clone(),
            initial_path_id,
        );
        let crypto = CryptoState::new(crypto, init_cid, side, &mut rng);
        #[cfg(test)]
        let (initial_pns, handshake_pns, pns) = match config.deterministic_packet_numbers {
            false => (
                PacketNumberSpace::new(now, Space::Initial, &mut rng),
                PacketNumberSpace::new(now, Space::Handshake, &mut rng),
                PacketNumberSpace::new(now, Space::Data, &mut rng),
            ),
            true => (
                PacketNumberSpace::new_deterministic(now, Space::Initial),
                PacketNumberSpace::new_deterministic(now, Space::Handshake),
                PacketNumberSpace::new_deterministic(now, Space::Data),
            ),
        };
        #[cfg(not(test))]
        let (initial_pns, handshake_pns, pns) = (
            PacketNumberSpace::new(now, Space::Initial, &mut rng),
            PacketNumberSpace::new(now, Space::Handshake, &mut rng),
            PacketNumberSpace::new(now, Space::Data, &mut rng),
        );

        let initial_path = PathState::new(local_cid, CidQueue::new(rem_cid), pns, Some(data));
        let state = State::handshake(Handshake {
            rem_cid_set: side.is_server(),
            expected_token: Bytes::new(),
            client_hello: None,
        });

        let mut this = Self {
            endpoint_config,
            crypto,
            handshake: HandshakeState {
                initial: Some(Box::new(initial_pns)),
                handshake: Some(Box::new(handshake_pns)),
                local_cid: loc_cid,
                rem_cid,
                rem_addr: addresses.remote,
                orig_rem_cid: rem_cid,
                initial_dst_cid: init_cid,
                retry_src_cid: None,
            },

            paths: PathMap::Single(initial_path),
            allow_mtud,
            state,
            side: connection_side,
            peer_params: TransportParameters::default(),

            events: VecDeque::new(),
            endpoint_events: VecDeque::new(),
            spin_enabled: config.allow_spin && rng.random_ratio(7, 8),
            spin: false,
            spaces: [
                PacketSpace::default(),
                PacketSpace::default(),
                PacketSpace::default(),
            ],
            highest_space: Space::Initial,
            permit_idle_reset: true,
            idle_timeout: match config.max_idle_timeout {
                None | Some(VarInt(0)) => None,
                Some(dur) => Some(Duration::from_millis(dur.0)),
            },
            timers: TimerTable::default(),
            authentication_failures: 0,

            close: false,

            ack_frequency: AckFrequencyState::new(get_max_ack_delay(
                &TransportParameters::default(),
            )),

            total_authed_packets: 0,

            streams: StreamsState::new(
                side,
                config.max_concurrent_uni_streams,
                config.max_concurrent_bidi_streams,
                config.send_window,
                config.receive_window,
                config.stream_receive_window,
            ),
            datagrams: DatagramState::default(),
            config,
            rng,
            stats: ConnectionStats::default(),
            version,
            dscp,
            // We don't know yet if multipath is enabled, only after handling the peer parameters
            // will we be able to determine if we need a packet scheduler.
            packet_scheduler: None,
            local_max_path_id: initial_path_id,
            rem_max_path_id: initial_path_id,
            abandoned_paths: Default::default(),
            steering: Steering::new(),
        };
        if path_validated {
            this.on_initial_path_validated();
        }
        if side.is_client() {
            // Kick off the connection
            this.write_crypto();
            this.init_0rtt();
        }
        this
    }

    /// Gets a reference to the [`PathData`] for a [`PathId`]
    fn path_ref(&self, path_id: PathId) -> Option<&PathData> {
        self.paths.get(path_id)?.data.active()
    }

    /// Gets a mutable reference to the [`PathData`] for a [`PathId`]
    fn path_mut(&mut self, path_id: PathId) -> Option<&mut PathData> {
        self.paths.get_mut(path_id)?.data.active_mut()
    }

    /// Gets the [`PathData`] for a known, active [`PathId`].
    ///
    /// # Panics
    ///
    /// Panics if `path_id` is unknown or [`PathDataState::Pending`]. Callers must ensure the
    /// path is active.
    #[track_caller]
    fn path_data(&self, path_id: PathId) -> &PathData {
        match &self.paths.get(path_id).expect("unknown path").data {
            PathDataState::Active(data) => data,
            PathDataState::Pending => panic!("path not active yet"),
        }
    }

    /// Mutable variant of [`path_data`](Self::path_data). Same invariants apply.
    #[track_caller]
    fn path_data_mut(&mut self, path_id: PathId) -> &mut PathData {
        match &mut self.paths.get_mut(path_id).expect("unknown path").data {
            PathDataState::Active(data) => data,
            PathDataState::Pending => panic!("path not active yet"),
        }
    }

    fn pns(&self, space_id: SpaceId) -> Option<&PacketNumberSpace> {
        match space_id {
            SpaceId::Initial | SpaceId::Handshake => self.handshake.pns(space_id.space()),
            SpaceId::Data(path_id) => Some(&self.paths.get(path_id)?.pns),
        }
    }

    fn pns_mut(&mut self, space_id: SpaceId) -> Option<&mut PacketNumberSpace> {
        match space_id {
            SpaceId::Initial | SpaceId::Handshake => self.handshake.pns_mut(space_id.space()),
            SpaceId::Data(path_id) => Some(&mut self.paths.get_mut(path_id)?.pns),
        }
    }

    /// Iterates over the spaces holding a distinct live packet number space for a path
    ///
    /// Every path has an Application Data space. The Initial and Handshake spaces exist
    /// only on the initial path and only until the handshake spaces are discarded.
    fn live_spaces(&self, path_id: PathId) -> impl Iterator<Item = SpaceId> {
        let on_initial_path = path_id == PathId::INITIAL;
        let initial =
            (on_initial_path && self.handshake.initial.is_some()).then_some(SpaceId::Initial);
        let handshake =
            (on_initial_path && self.handshake.handshake.is_some()).then_some(SpaceId::Handshake);
        initial
            .into_iter()
            .chain(handshake)
            .chain(std::iter::once(SpaceId::Data(path_id)))
    }

    /// Tripwire for the keys/PNS lifecycle convention
    ///
    /// Handshake keys and their packet number space are only ever discarded together in
    /// [`Self::discard_space`]. Every site that unwraps a handshake PNS after checking
    /// keys relies on this.
    fn debug_assert_keys_imply_pns(&self) {
        debug_assert!(
            !self.crypto.has_keys(EncryptionLevel::Initial) || self.handshake.initial.is_some(),
            "Initial keys live without an Initial packet number space"
        );
        debug_assert!(
            !self.crypto.has_keys(EncryptionLevel::Handshake) || self.handshake.handshake.is_some(),
            "Handshake keys live without a Handshake packet number space"
        );
    }

    fn ensure_path(
        &mut self,
        path_id: PathId,
        local: SocketAddr,
        remote: SocketAddr,
        now: Instant,
        config: Option<PathConfig>,
        pn: Option<u64>,
    ) {
        if let Some(path) = self
            .paths
            .get_mut(path_id)
            .and_then(|p| matches!(&p.data, PathDataState::Pending).then_some(p))
        {
            // Path already exists but is pending, update addresses and other info
            let peer_max_udp_payload_size =
                u16::try_from(self.peer_params.max_udp_payload_size.into_inner())
                    .unwrap_or(u16::MAX);
            let mut data = PathData::new(
                FourTuple { remote, local },
                self.allow_mtud,
                Some(peer_max_udp_payload_size),
                path.migration_counter,
                now,
                config.unwrap_or(self.config.path_config.clone()),
                path_id,
            );
            #[cfg(feature = "recv-ts")]
            if let Some(max) = self.peer_params.max_receive_timestamps_per_ack {
                data.ack_timestamp_builder.get_or_insert_with(|| {
                    let shift = TransportParameters::default()
                        .receive_timestamps_exponent
                        .into_inner();
                    ack_recv_timestamp::AckTimestampBuilder::new(shift, max.into_inner())
                });
            }
            data.challenge = Some(self.rng.random());
            data.challenge_pending = true;

            // safe: we know the path exists but is pending
            let path = self.paths.get_mut(path_id).unwrap();
            path.data = PathDataState::Active(data);

            if let Some(pn) = pn {
                path.pns.dedup.insert(pn);
            }

            self.steering.new_path(path_id);

            self.timers.set(
                (path_id, BaseTimer::PathValidation),
                now + 3 * self.pto(SpaceId::Data(path_id)),
            );
        }
    }

    fn active_paths(&self) -> impl Iterator<Item = (PathId, &PathData)> {
        self.paths
            .iter()
            .filter_map(|(id, p)| Some((id, p.data.active()?)))
    }

    /// Active paths that can currently carry traffic
    ///
    /// Narrows [`Self::active_paths`] to paths that are still usable, excluding those whose local
    /// link went down or that have been abandoned. Use this when selecting a path to send on, so a
    /// parked link is never chosen.
    fn usable_paths(&self) -> impl Iterator<Item = (PathId, &PathData)> {
        self.active_paths().filter(|(_, p)| p.is_usable())
    }

    /// Returns the next time at which `handle_timeout` should be called
    ///
    /// The value returned may change after:
    /// - the application performed some I/O on the connection
    /// - a call was made to `handle_event`
    /// - a call to `poll_transmit` returned `Some`
    /// - a call was made to `handle_timeout`
    #[must_use]
    pub fn poll_timeout(&mut self) -> Option<Instant> {
        self.timers.peek()
    }

    /// Returns application-facing events
    ///
    /// Connections should be polled for events after:
    /// - a call was made to `handle_event`
    /// - a call was made to `handle_timeout`
    #[must_use]
    pub fn poll(&mut self) -> Option<Event> {
        if let Some(x) = self.events.pop_front() {
            return Some(x);
        }

        if let Some(event) = self.streams.poll() {
            return Some(Event::Stream(event));
        }

        if let Some(event) = self.steering.poll() {
            return Some(Event::Group(event));
        }

        if let Some(err) = self.state.take_error() {
            return Some(Event::ConnectionLost { reason: err });
        }

        None
    }

    /// Return endpoint-facing events
    #[must_use]
    pub fn poll_endpoint_events(&mut self) -> Option<EndpointEvent> {
        self.endpoint_events.pop_front().map(EndpointEvent)
    }

    /// Provide control over streams
    #[must_use]
    pub fn streams(&mut self) -> Streams<'_> {
        Streams {
            state: &mut self.streams,
            conn_state: &self.state,
        }
    }

    /// Provide control over streams
    #[must_use]
    pub fn recv_stream(&mut self, id: StreamId) -> RecvStream<'_> {
        assert!(id.dir() == Dir::Bi || id.initiator() != self.side.side());
        RecvStream {
            id,
            state: &mut self.streams,
            pending: &mut self.spaces[Space::Data].pending,
        }
    }

    /// Provide control over streams
    #[must_use]
    pub fn send_stream(&mut self, id: StreamId) -> SendStream<'_> {
        assert!(id.dir() == Dir::Bi || id.initiator() == self.side.side());
        SendStream {
            id,
            state: &mut self.streams,
            pending: &mut self.spaces[Space::Data].pending,
            conn_state: &self.state,
        }
    }

    /// Control datagrams
    pub fn datagrams(&mut self) -> Datagrams<'_> {
        Datagrams { conn: self }
    }

    /// Provide control over a single active path
    ///
    /// Fails with [`PathError::Pending`] while the path is not yet validated, with
    /// [`ClosePathError::AlreadyClosed`] for an abandoned path, and with
    /// [`PathError::NotFound`] for a path that never existed.
    ///
    /// Closing a path is a connection-level operation, see [`Connection::close_path`].
    ///
    /// [`Connection::close_path`]: Connection::close_path
    #[must_use]
    pub fn path(&mut self, path_id: PathId) -> Result<Path<'_>, PathError> {
        let state = if let Some(state) = self.paths.get_mut(path_id) {
            if !state.is_active() {
                return Err(PathError::Pending);
            }
            state
        } else if self.abandoned_paths.contains(&path_id) {
            return Err(PathError::Close(ClosePathError::AlreadyClosed));
        } else {
            return Err(PathError::NotFound);
        };

        Ok(Path {
            id: path_id,
            state,
            space: &mut self.spaces[Space::Data],
            timers: &mut self.timers,
        })
    }

    /// Provide control over steering groups
    #[must_use]
    pub fn groups(&mut self) -> Groups<'_> {
        Groups {
            steering: &mut self.steering,
            streams: &mut self.streams,
            datagrams: &mut self.datagrams,
        }
    }

    /// Returns packets to transmit
    ///
    /// Connections should be polled for transmit after:
    /// - the application performed some I/O on the connection
    /// - a call was made to `handle_event`
    /// - a call was made to `handle_timeout`
    ///
    /// `max_datagrams` specifies how many datagrams can be returned inside a
    /// single Transmit using GSO. This must be at least 1.
    ///
    /// Support for multipath is provided through this method.
    #[must_use]
    pub fn poll_transmit<'a>(
        &'a mut self,
        now: Instant,
        max_datagrams: NonZeroUsize,
    ) -> Transmitter<'a> {
        Transmitter::new(self, now, max_datagrams)
    }

    fn transmit_phase(&self) -> TransmitPhase {
        match &self.state.as_type() {
            StateType::Closed | StateType::Draining | StateType::Drained => TransmitPhase::Closing,
            StateType::Handshake => TransmitPhase::Handshake,
            StateType::Established
                if self.crypto.has_keys(EncryptionLevel::Initial)
                    || self.crypto.has_keys(EncryptionLevel::Handshake) =>
            {
                TransmitPhase::Handshake
            }
            StateType::Established => TransmitPhase::Established,
        }
    }

    /// Process `ConnectionEvent`s generated by the associated `Endpoint`
    ///
    /// Will execute protocol logic upon receipt of a connection event, in turn preparing signals
    /// (including application `Event`s, `EndpointEvent`s and outgoing datagrams) that should be
    /// extracted through the relevant methods.
    #[hotpath::measure]
    pub fn handle_event(&mut self, event: ConnectionEvent) {
        use ConnectionEventInner::*;
        match event.0 {
            Datagram(DatagramConnectionEvent {
                now,
                path_id,
                addresses,
                ecn,
                first_decode,
                remaining,
            }) => {
                // If this packet could initiate a migration and we're a client or a server that
                // forbids migration, drop the datagram. This could be relaxed to heuristically
                // permit NAT-rebinding-like migration.
                if let Some(known_remote) = self
                    .paths
                    .get(path_id)
                    .and_then(|path| path.data.active())
                    .map(|active| active.addresses.remote)
                {
                    if addresses.remote != known_remote && !self.side.remote_may_migrate() {
                        trace!(
                            "discarding packet from unrecognized peer {}",
                            addresses.remote
                        );
                        return;
                    }
                }

                let was_anti_amplification_blocked = self
                    .path_ref(path_id)
                    .map_or(true, |path| path.anti_amplification_blocked(1));

                self.stats.udp_rx.datagrams += 1;
                self.stats.udp_rx.bytes += first_decode.len() as u64;
                let data_len = first_decode.len();

                self.handle_decode(now, addresses, path_id, ecn, first_decode);
                // The current `path` might have changed inside `handle_decode`,
                // since the packet could have triggered a migration. Make sure
                // the data received is accounted for the most recent path by accessing
                // `path` after `handle_decode`.
                if let Some(path_data) = self.path_mut(path_id) {
                    path_data.total_recvd = path_data.total_recvd.saturating_add(data_len as u64);
                } else {
                    return; // Should never happen but exit early to avoid any potential panics below
                }

                if let Some(data) = remaining {
                    self.stats.udp_rx.bytes += data.len() as u64;
                    self.handle_coalesced(now, addresses.remote, path_id, ecn, data);
                }

                // safe for both unwrap because path exists and is active if we are here
                let path = self
                    .paths
                    .get_mut(path_id)
                    .unwrap()
                    .data
                    .active_mut()
                    .unwrap();
                self.config.qlog_sink.emit_recovery_metrics(
                    path.pto_count,
                    path,
                    now,
                    self.handshake.orig_rem_cid,
                );

                if was_anti_amplification_blocked {
                    // A prior attempt to set the loss detection timer may have failed due to
                    // anti-amplification, so ensure it's set now. Prevents a handshake deadlock if
                    // the server's first flight is lost.
                    self.set_loss_detection_timer(now, path_id);
                }
            }
            NewIdentifiers(ids, now) => {
                // All CIDs in this event share the same path_id
                let path_id = if let Some(first_cid) = ids.first() {
                    let path_id = first_cid.path_id;

                    // PathState was created as Pending in issue_first_path_cids if the path is not yet opened
                    let Some(path) = self.paths.get_mut(path_id) else {
                        warn!("NewIdentifiers for unknown path {}", path_id);
                        return;
                    };
                    path.local_cid.new_cids(&ids, now);

                    path_id
                } else {
                    // Handle case where ids is empty (should never happen)
                    warn!("Handle NewIdentifiers with empty ids");
                    PathId::INITIAL
                };

                ids.into_iter().rev().for_each(|frame| {
                    self.spaces[Space::Data].pending.new_cids.push(frame);
                });
                // Always update Timer::PerPath::PushNewCid
                self.reset_cid_retirement(path_id);
            }
        }
    }

    /// Process timer expirations
    ///
    /// Executes protocol logic, potentially preparing signals (including application `Event`s,
    /// `EndpointEvent`s and outgoing datagrams) that should be extracted through the relevant
    /// methods.
    ///
    /// It is most efficient to call this immediately after the system clock reaches the latest
    /// `Instant` that was output by `poll_timeout`; however spurious extra calls will simply
    /// no-op and therefore are safe.
    #[hotpath::measure]
    pub fn handle_timeout(&mut self, now: Instant) {
        while let Some((timer, _time)) = self.timers.expire_before(now) {
            trace!(?timer, at=?now, "timeout");
            match timer {
                Timer::Conn(timer) => match timer {
                    ConnTimer::Close => {
                        self.drained(None);
                    }
                    ConnTimer::Idle => {
                        self.kill(ConnectionError::TimedOut);
                    }
                    ConnTimer::KeyDiscard => {
                        self.crypto.discard_temporary_keys();
                    }
                    ConnTimer::KeepAlive => {
                        // A keep-alive only keeps the connection alive if it can actually leave on
                        // the chosen path, so a parked link is skipped. Among usable paths an
                        // Available one is preferred over a Backup, falling back to any usable path.
                        let path_id = self
                            .usable_paths()
                            .find(|(_, p)| {
                                p.path_status.effective_status(self.side())
                                    == PathStatusType::Available
                            })
                            .or_else(|| self.usable_paths().next())
                            .map(|(id, _)| id)
                            .unwrap_or(PathId::INITIAL);
                        trace!("sending connection keep-alive on path {path_id}");
                        self.ping_on_path(path_id);
                    }
                    ConnTimer::Scheduler => tracing::trace!("scheduler defer timer expired"),
                },
                Timer::PerPath(path_id, timer) => {
                    let span = trace_span!("per-path timer fired", %path_id, ?timer);
                    let _guard = span.enter();
                    match timer {
                        timer::PathTimer::Base(timer) => match timer {
                            BaseTimer::LossDetection => {
                                self.on_loss_detection_timeout(now, path_id);

                                if let Some(data) = self
                                    .paths
                                    .get_mut(path_id)
                                    .and_then(|path| path.data.active_mut())
                                {
                                    self.config.qlog_sink.emit_recovery_metrics(
                                        data.pto_count,
                                        data,
                                        now,
                                        self.handshake.orig_rem_cid,
                                    );
                                }
                            }
                            BaseTimer::PathValidation => {
                                let Some(path) = self.paths.get_mut(path_id) else {
                                    continue;
                                };
                                debug!("path validation failed");
                                if let Some((_, prev)) = path.prev.take() {
                                    path.data = PathDataState::Active(prev);
                                } else {
                                    self.events.push_back(Event::Path(PathEvent::LocallyClosed {
                                        id: path_id,
                                        error: PathError::ValidationFailed,
                                    }));
                                }
                                if let PathDataState::Active(data) = &mut path.data {
                                    data.challenge = None;
                                    data.challenge_pending = false;
                                }

                                if path_id != PathId::INITIAL {
                                    let _ = self.close_path_inner(
                                        now,
                                        path_id,
                                        TransportErrorCode::PATH_UNSTABLE_OR_POOR,
                                    );
                                }
                            }
                            BaseTimer::Pacing => trace!("pacing timer expired"),
                            BaseTimer::PushNewCid => {
                                // Update `retire_prior_to` field in NEW_CONNECTION_ID frame
                                if let Some(path) = self.paths.get_mut(path_id) {
                                    let num_new_cid = path.local_cid.on_cid_timeout().into();
                                    if !self.state.is_closed() {
                                        trace!(
                                            "push a new cid to peer for path ID {} RETIRE_PRIOR_TO field {}",
                                            path_id,
                                            path.local_cid.retire_prior_to()
                                        );
                                        self.endpoint_events.push_back(
                                            EndpointEventInner::NeedIdentifiers(
                                                now,
                                                path_id,
                                                num_new_cid,
                                            ),
                                        );
                                    }
                                } else {
                                    warn!("no CidState for path ID {}", path_id);
                                }
                            }
                            BaseTimer::MaxAckDelay => {
                                trace!("max ack delay reached on path {path_id}");
                                // This timer is only armed in the Data space
                                if let Some(pns) = self.paths.get_mut(path_id).map(|p| &mut p.pns) {
                                    pns.pending_acks.on_max_ack_delay_timeout();
                                }
                            }

                            BaseTimer::Abandon => {
                                trace!("Path Id {path_id} abandoned");
                                self.drop_path_state(path_id, now);
                            }
                            BaseTimer::AbandonConfirm => {
                                trace!(
                                    "Path ID {path_id} did not receive the required PATH_ABANDON frame to confirm the closure"
                                );
                                let reason = ConnectionClose {
                                    error_code: TransportErrorCode::PROTOCOL_VIOLATION,
                                    frame_type: MaybeFrame::Known(FrameType::PathAbandon),
                                    reason: Bytes::from_static(
                                        b"peer never confirmed path abandonment",
                                    ),
                                };
                                self.close_inner(now, reason, false);
                            }
                        },
                        timer::PathTimer::Traffic(timer) => match timer {
                            TrafficTimer::KeepAlive => {
                                trace!("sending a keep-alive on path ID {path_id}");
                                self.ping_on_path(path_id);
                            }
                            TrafficTimer::Idle => {
                                trace!("path {path_id} idle timeout");
                                self.events
                                    .push_back(Event::Path(PathEvent::IdleTimeout { id: path_id }));
                                self.fail_path_unreachable(now, path_id);
                            }
                            TrafficTimer::MtuProbe => {
                                trace!("requesting a new MTU probe");
                                if let Some(path) = self.paths.get_mut(path_id) {
                                    path.pns.mtu_probe = true;
                                }
                            }
                            TrafficTimer::BlackHoleDetection => {
                                let mut shrank = false;
                                if let Some(path) = self.paths.get_mut(path_id) {
                                    if let Some(active) = path.data.active_mut() {
                                        if active.mtud.confirm_black_hole(now) {
                                            active
                                                .congestion
                                                .on_mtu_update(active.mtud.current_mtu());
                                            path.stats.black_holes_detected += 1;
                                            shrank = true;
                                        }
                                    }
                                }
                                if shrank {
                                    // The path's MTU just shrank. Drop the datagrams that now fit none
                                    // of the carrying paths of the groups carrying on it, so a too-big
                                    // head can't block a group's queue.
                                    let groups: Vec<usize> =
                                        self.steering.carrying_groups(path_id).collect();
                                    self.drop_oversized_datagrams(&groups);
                                }
                            }
                        },
                    }
                }
            }
        }
    }

    /// Close a connection immediately
    ///
    /// This does not ensure delivery of outstanding data. It is the application's responsibility to
    /// call this only when all important communications have been completed, e.g. by calling
    /// [`SendStream::finish`] on outstanding streams and waiting for the corresponding
    /// [`StreamEvent::Finished`] event.
    ///
    /// If [`Streams::send_streams`] returns 0, all outstanding stream data has been
    /// delivered. There may still be data from the peer that has not been received.
    ///
    /// [`StreamEvent::Finished`]: crate::StreamEvent::Finished
    pub fn close(&mut self, now: Instant, error_code: VarInt, reason: Bytes) {
        self.close_inner(now, ApplicationClose { error_code, reason }, true)
    }

    /// Enter the closed state (RFC 9000 §10.2.1).
    ///
    /// The connection retransmits CONNECTION_CLOSE in response to incoming
    /// packets until the close timer expires.
    fn close_inner<R: Into<state::CloseReason>>(
        &mut self,
        now: Instant,
        reason: R,
        is_local: bool,
    ) {
        if self.state.is_closed() {
            return;
        }
        if is_local {
            self.state.close_locally(reason);
        } else {
            self.state.close_by_peer(reason);
        }
        self.close_common();
        self.set_close_timer(now);
        self.close = true;
    }

    /// Enter the draining state.
    ///
    /// The connection is silent: no further packets are sent until the close
    /// timer expires.
    fn draining(&mut self, now: Instant, error: Option<ConnectionError>) {
        if !self.state.is_closed() {
            self.close_common();
            self.set_close_timer(now);
        }
        self.state.move_to_draining(error);
    }

    /// Enter the terminal drained state.
    ///
    /// The connection is fully torn down and the endpoint is notified to
    /// release its resources.
    fn drained(&mut self, error: Option<ConnectionError>) {
        match self.state.as_type() {
            StateType::Drained => return,
            StateType::Handshake | StateType::Established => self.close_common(),
            StateType::Closed | StateType::Draining => {} // already cleaned up
        }

        self.state.move_to_drained(error);
        self.endpoint_events.push_back(EndpointEventInner::Drained);
    }

    /// Returns connection statistics
    pub fn stats(&mut self) -> ConnectionStats {
        self.stats.queued_datagrams = self.datagrams.queued_datagrams();
        self.stats.queued_datagrams_bytes = self.datagrams.outgoing_total;

        (self.stats.queued_streams, self.stats.queued_streams_bytes) =
            self.streams.queued_streams_stats();

        self.stats.clone()
    }

    /// Iterator over statistics for all paths
    pub fn paths_stats(&self) -> impl Iterator<Item = (PathId, PathStats)> + '_ {
        self.paths
            .iter()
            .map(|(id, path)| (id, PathStats::from(path)))
    }

    /// Statistics for a steering group's carrying paths
    ///
    /// One entry per path in the group's carrying set, in the same order as
    /// [`Groups::paths`]. Empty while the group is suspended. Fails with
    /// [`GroupError::UnknownGroup`] for a group that was never created on this connection.
    pub fn group_path_stats(&self, group_id: GroupId) -> Result<Vec<PathStats>, GroupError> {
        Ok(self.group_path_stats_iter(group_id)?.collect())
    }

    /// Iterator over the statistics of a steering group's carrying paths
    ///
    /// The borrowing, non-allocating counterpart to [`Self::group_path_stats`], yielding the
    /// same entries in the same order.
    pub fn group_path_stats_iter(
        &self,
        group_id: GroupId,
    ) -> Result<impl Iterator<Item = PathStats> + '_, GroupError> {
        let ids = self.steering.get_paths(group_id)?;
        Ok(ids
            .iter()
            .filter_map(|&id| self.paths.get(id))
            .map(PathStats::from))
    }

    /// Ping the remote endpoint through path 0
    ///
    /// Causes an ACK-eliciting packet to be transmitted.
    pub fn ping(&mut self) {
        self.ping_on_path(PathId::INITIAL);
    }

    /// Ping the remote endpoint through a specific path
    pub fn ping_on_path(&mut self, path_id: PathId) {
        if let Some(pns) = self.pns_mut(SpaceId::new(self.highest_space, path_id)) {
            pns.ping_pending = true;
        } else {
            trace!("PING: No PacketNumberSpace for path ID {}", path_id);
        }
    }

    /// Update traffic keys spontaneously
    ///
    /// This can be useful for testing key updates, as they otherwise only happen infrequently.
    pub fn force_key_update(&mut self) {
        if !self.state.is_established() {
            debug!("ignoring forced key update in illegal state");
            return;
        }
        if self.crypto.prev_crypto.is_some() {
            // We already just updated, or are currently updating, the keys. Concurrent key updates
            // are illegal.
            debug!("ignoring redundant forced key update");
            return;
        }
        self.crypto.update_keys(None, false);
    }

    // Compatibility wrapper for quinn < 0.11.7. Remove for 0.12.
    #[doc(hidden)]
    #[deprecated]
    pub fn initiate_key_update(&mut self) {
        self.force_key_update();
    }

    /// Get a session reference
    pub fn crypto_session(&self) -> &dyn crypto::Session {
        self.crypto.session.as_ref()
    }

    /// Whether the connection is in the process of being established
    ///
    /// If this returns `false`, the connection may be either established or closed, signaled by the
    /// emission of a `Connected` or `ConnectionLost` message respectively.
    pub fn is_handshaking(&self) -> bool {
        self.state.is_handshake()
    }

    /// Whether the connection is closed
    ///
    /// Closed connections cannot transport any further data. A connection becomes closed when
    /// either peer application intentionally closes it, or when either transport layer detects an
    /// error such as a time-out or certificate validation failure.
    ///
    /// A `ConnectionLost` event is emitted with details when the connection becomes closed.
    pub fn is_closed(&self) -> bool {
        self.state.is_closed()
    }

    /// Whether there is no longer any need to keep the connection around
    ///
    /// Closed connections become drained after a brief timeout to absorb any remaining in-flight
    /// packets from the peer. All drained connections have been closed.
    pub fn is_drained(&self) -> bool {
        self.state.is_drained()
    }

    /// For clients, if the peer accepted the 0-RTT data packets
    ///
    /// The value is meaningless until after the handshake completes.
    pub fn accepted_0rtt(&self) -> bool {
        self.crypto.accepted_0rtt()
    }

    /// Whether 0-RTT is/was possible during the handshake
    pub fn has_0rtt(&self) -> bool {
        self.crypto.zero_rtt_enabled()
    }

    /// Whether there are any pending retransmits
    pub fn has_pending_retransmits(&self) -> bool {
        !self.spaces[Space::Data].pending.is_empty(&self.streams)
    }

    /// Look up whether we're the client or server of this Connection
    pub fn side(&self) -> Side {
        self.side.side()
    }

    /// Check if both endpoints have advertised support for multipath QUIC by including
    /// the `initial_max_path_id` transport parameter
    fn multipath_negotiated(&self) -> bool {
        self.config.multipath_enabled() && self.peer_params.multipath_enabled()
    }

    /// Check if the multipath extension is enabled for this connection
    ///
    /// Returns `true` once multipath has been negotiated and the local TLS handshake
    /// has completed (RFC 9001 §4.1.1).
    pub fn multipath_enabled(&self) -> bool {
        self.multipath_negotiated() && self.state.handshake_complete()
    }

    /// Get the maximum path ID if multipath is enabled
    ///
    /// Returns `Some(PathId)` if multipath is enabled, `None` otherwise.
    /// The returned value is the minimum of local and peer max path IDs.
    pub fn negotiated_max_path_id(&self) -> Option<PathId> {
        self.multipath_enabled()
            .then(|| self.local_max_path_id.min(self.rem_max_path_id))
    }

    /// Open a new network path to `remote` from `local`
    ///
    /// Establishes another concurrent path on a multipath QUIC connection. When `config` is
    /// provided it acts as a per-path override for this path only. Otherwise the path
    /// inherits the connection's default [`PathConfig`] from the [`TransportConfig`].
    ///
    /// Returns the [`PathId`] assigned to the new path, which starts in a pending state
    /// until address validation against `remote` completes. Requires the multipath extension
    /// to have been negotiated with the peer and may only be called on the client side.
    pub fn open_path(
        &mut self,
        now: Instant,
        local: SocketAddr,
        remote: SocketAddr,
        config: Option<PathConfig>,
    ) -> Result<PathId, PathError> {
        if !self.multipath_negotiated() {
            return Err(PathError::MultipathNotNegotiated);
        } else if !self.multipath_enabled() || self.crypto.has_keys(EncryptionLevel::Handshake) {
            return Err(PathError::HandshakeUnconfirmed);
        } else if self.side.is_server() {
            return Err(PathError::ServerNotAllowed);
        }

        // MPQUIC spec forbids establishing new paths to the peer's handshake
        // address when the peer advertised disable_active_migration. Paths to other
        // addresses (e.g. preferred_address) remain allowed.
        if self.peer_params.disable_active_migration && remote == self.handshake.rem_addr {
            return Err(PathError::ActiveMigrationDisabled);
        }

        // Find the first Pending path (CIDs allocated but not yet opened)
        let path_id = self
            .paths
            .iter()
            .find_map(|(id, p)| matches!(p.data, PathDataState::Pending).then_some(id));

        let path_id = match path_id {
            Some(id) if Some(id) <= self.negotiated_max_path_id() => id,
            id => {
                let next = match id {
                    Some(id) => id,
                    None => self
                        .paths
                        .keys()
                        .last()
                        .ok_or(PathError::NotFound)?
                        .next()
                        .ok_or(PathError::MaxPaths)?,
                };
                let err =
                    MaxPathIdError::compare(next, self.local_max_path_id, self.rem_max_path_id);
                if matches!(err, MaxPathIdError::Both | MaxPathIdError::Remote) {
                    self.spaces[Space::Data].pending.paths_blocked = true;
                }
                return Err(PathError::MaxPathIdReached(err));
            }
        };

        if self
            .paths
            .get(path_id)
            .and_then(|p| p.rem_cid.active())
            .is_none()
        {
            self.spaces[Space::Data]
                .pending
                .path_cids_blocked
                .insert(path_id);
            return Err(PathError::RemoteCidsExhausted);
        }

        self.ensure_path(path_id, local, remote, now, config, None);

        Ok(path_id)
    }

    /// Closes a path
    ///
    /// Should never be called if multipath is not enabled or it will simply return `Ok(())`.
    ///
    /// The closing path is dropped from the candidate set of every steering group (see
    /// [`Groups::create`]). Send streams in a group left with no candidates at all
    /// will be stopped once the path is dropped. A [`StreamEvent::Stopped`] event carrying
    /// the [`APPLICATION_ABANDON_PATH`] error code is emitted in that case, and subsequent
    /// writes fail with [`WriteError::Stopped`]. Groups with remaining candidates keep
    /// sending on those.
    ///
    /// [`Groups::create`]: crate::Groups::create
    /// [`StreamEvent::Stopped`]: crate::StreamEvent::Stopped
    /// [`APPLICATION_ABANDON_PATH`]: crate::TransportErrorCode::APPLICATION_ABANDON_PATH
    pub fn close_path(&mut self, now: Instant, path_id: PathId) -> Result<(), ClosePathError> {
        self.close_path_inner(now, path_id, TransportErrorCode::APPLICATION_ABANDON_PATH)
    }

    fn close_path_inner(
        &mut self,
        now: Instant,
        path_id: PathId,
        error_code: TransportErrorCode,
    ) -> Result<(), ClosePathError> {
        if !self.multipath_enabled() {
            return Ok(());
        }

        if self.abandoned_paths.contains(&path_id) || Some(path_id) > self.negotiated_max_path_id()
        {
            return Err(ClosePathError::AlreadyClosed);
        }

        let count = self.active_paths().count() == 1;
        let Some(path) = self.path_mut(path_id) else {
            return Ok(());
        };

        if count {
            return Err(ClosePathError::LastPath);
        }

        if path.is_abandoned() {
            return Err(ClosePathError::AlreadyClosed);
        }

        path.abandon();
        if let Some(scheduler) = self.packet_scheduler.as_mut() {
            scheduler.on_path_abandoned(path_id);
        }
        self.spaces[Space::Data]
            .pending
            .path_abandons
            .insert(path_id, error_code);

        self.timers.set(
            (path_id, BaseTimer::AbandonConfirm),
            now + 3 * self.pto_max_path(Space::Data),
        );
        self.timers.stop_traffic(path_id);

        Ok(())
    }

    /// Iterator over currently active paths
    pub fn iter_paths(&self) -> impl Iterator<Item = PathId> + '_ {
        self.active_paths().map(|(id, _)| id)
    }

    /// Resolve a path identifier against the active paths, returning its [`PathId`] if present
    ///
    /// Accepts a raw `u32` or an existing [`PathId`]. Returns `None` when no such path is active.
    /// This is the only way a [`PathId`] is handed out, so one can never name a path that does
    /// not exist.
    pub fn path_id(&self, path: impl IntoPathId) -> Option<PathId> {
        let id = PathId(path.as_raw());
        self.paths.get(id).map(|_| id)
    }

    /// The minimum round-trip-time estimate among the connection's active paths
    ///
    /// Per-path estimates are available through [`Path::rtt`].
    ///
    /// [`Path::rtt`]: crate::Path::rtt
    pub fn min_rtt(&self) -> Duration {
        self.active_paths()
            .map(|(_, d)| d.rtt.get())
            .min()
            .unwrap_or_default()
    }

    /// Apply a new [`PathConfig`] to an existing path and restart its path-specific subsystems
    ///
    /// Replaces the [`PathConfig`] currently associated with `path_id` and resets the
    /// congestion controller, round-trip estimator, and MTU discovery using the new values.
    /// Future calls to [`Path::reset`] will also use this configuration.
    ///
    /// Has no effect if `path_id` refers to an unknown path or one that is not yet active.
    ///
    /// [`Path::reset`]: crate::Path::reset
    pub fn reconfigure_path(&mut self, now: Instant, path_id: PathId, config: PathConfig) {
        if let Some(data) = self
            .paths
            .get_mut(path_id)
            .and_then(|path| path.data.active_mut())
        {
            data.config = config;
            data.reset(now, path_id);
            self.reset_keep_alive(now, path_id);
            self.reset_path_idle_timeout(now, path_id);
            self.reset_mtu_probe_timeout(now, path_id);
        }
    }

    /// Report that the local interface backing `path_id` went down or came back up
    ///
    /// Driven by the application from a local link event, for example an `rtnetlink` watcher. The
    /// application tracks which path runs over which interface, so it names the path directly rather
    /// than an address, which may already be gone by the time the interface drops.
    ///
    /// With `up` set to `false` the path fails over without being abandoned: selection routes
    /// traffic to other paths while this path keeps its identity and validation, and its keepalive
    /// and idle timers are quieted so a downed link is neither probed nor allowed to time the path
    /// out. With `up` set to `true` a path this signal previously downed returns to service
    /// directly, with no re-validation. A path that failed for any other reason, or is not yet
    /// validated, is left untouched, since a local link event says nothing about the network beyond
    /// the first hop.
    pub fn set_path_link_up(&mut self, now: Instant, path_id: PathId, up: bool) {
        if let Some(path) = self.path_mut(path_id) {
            if up {
                if path.local_link_up() {
                    self.steering.on_path_usable_changed(path_id, true);
                    self.reset_keep_alive(now, path_id);
                    self.reset_path_idle_timeout(now, path_id);
                    self.reset_mtu_probe_timeout(now, path_id);
                }
            } else if path.local_link_down() {
                let lost_mtu_probe = path.mtud.in_flight_mtu_probe();
                self.steering.on_path_usable_changed(path_id, false);
                self.timers.stop_per_path(path_id);
                self.declare_lost_packets(now, path_id, lost_mtu_probe);
            }
        }
    }

    /// Modify the number of remotely initiated streams that may be concurrently open
    ///
    /// No streams may be opened by the peer unless fewer than `count` are already open. Large
    /// `count`s increase both minimum and worst-case memory consumption.
    pub fn set_max_concurrent_streams(&mut self, dir: Dir, count: VarInt) {
        self.streams.set_max_concurrent(dir, count);
        // If the limit was reduced, then a flow control update previously deemed insignificant may
        // now be significant.
        let pending = &mut self.spaces[Space::Data].pending;
        self.streams.queue_max_stream_id(pending);
    }

    /// Current number of remotely initiated streams that may be concurrently open
    ///
    /// If the target for this limit is reduced using [`set_max_concurrent_streams`](Self::set_max_concurrent_streams),
    /// it will not change immediately, even if fewer streams are open. Instead, it will
    /// decrement by one for each time a remotely initiated stream of matching directionality is closed.
    pub fn max_concurrent_streams(&self, dir: Dir) -> u64 {
        self.streams.max_concurrent(dir)
    }

    /// See [`TransportConfig::send_window()`]
    pub fn set_send_window(&mut self, send_window: u64) {
        self.streams.set_send_window(send_window);
    }

    /// See [`TransportConfig::receive_window()`]
    pub fn set_receive_window(&mut self, receive_window: VarInt) {
        if self.streams.set_receive_window(receive_window) {
            self.spaces[Space::Data].pending.max_data = true;
        }
    }

    /// Get the local maximum path ID
    pub fn local_max_path_id(&self) -> PathId {
        self.local_max_path_id
    }

    /// Get the remote maximum path ID
    pub fn remote_max_path_id(&self) -> PathId {
        self.rem_max_path_id
    }

    /// Increases the maximum number of paths that a connection can use.
    ///
    /// If multipath is not enabled or that the `path_id` given is lower than the current
    /// maximum, this will have no effect.
    pub fn set_max_path_id(&mut self, now: Instant, path_id: impl IntoPathId) {
        let path_id = PathId(path_id.as_raw());
        if self.multipath_enabled() && path_id > self.local_max_path_id {
            let from = self
                .local_max_path_id
                .next()
                .expect("path_id > local_max_path_id implies local_max_path_id < u32::MAX");
            self.local_max_path_id = path_id;
            self.spaces[Space::Data].pending.max_path_id = true;
            self.issue_first_path_cids(
                now,
                from,
                self.negotiated_max_path_id().unwrap(), // safe: multipath is enabled
            );
            self.paths.reserve(self.local_max_path_id);
        }
    }

    #[hotpath::measure]
    fn on_ack_received(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        ack: Ack,
    ) -> Result<(), TransportError> {
        // Ensure that the path exists and is active
        let path_id = space_id.path();
        match self.paths.get(path_id) {
            None => {
                if path_id > self.local_max_path_id {
                    return Err(TransportError::PROTOCOL_VIOLATION(
                        "PATH_ACK with path ID larger than announced max path ID",
                    ));
                }
                trace!(%space_id, "ignoring ACK for unopened path");
                return Ok(());
            }
            Some(path) if !path.is_active() => {
                trace!(%space_id, "ignoring ACK for inactive path");
                return Ok(());
            }
            Some(_) => {}
        }

        let ack_delay = if !matches!(space_id, SpaceId::Data(_)) {
            Duration::from_micros(0)
        } else {
            cmp::min(
                self.ack_frequency.peer_max_ack_delay,
                Duration::from_micros(ack.delay << self.peer_params.ack_delay_exponent.0),
            )
        };

        // safe: from here every unwrap on path_id is safe. The handshake PNS unwraps are
        // safe too: an ACK in a handshake space was decrypted with that space's keys, and
        // keys and PNS are discarded together in `discard_space`.
        let pns = self.pns_mut(space_id).unwrap();
        if ack.largest >= pns.next_packet_number {
            return Err(TransportError::PROTOCOL_VIOLATION("unsent packet acked"));
        }
        let new_largest = {
            if pns.largest_acked_packet.is_none_or(|pn| ack.largest > pn) {
                pns.largest_acked_packet = Some(ack.largest);
                if let Some(info) = pns.sent_packets.get(ack.largest) {
                    // This should always succeed, but a misbehaving peer might ACK a packet we
                    // haven't sent. At worst, that will result in us spuriously reducing the
                    // congestion window.
                    pns.largest_acked_packet_sent = info.time_sent;
                }
                true
            } else {
                false
            }
        };

        // Avoid DoS from unreasonably huge ack ranges by filtering out just the new acks.
        // We can use `unwrap()` here because we know the PNS exists since we called `ensure_pns()`
        // above.
        let mut newly_acked: ArrayRangeSet = ArrayRangeSet::new();
        for range in ack.iter() {
            pns.check_ack(range.clone())?;
            for (pn, _) in pns.sent_packets.iter_range(range) {
                newly_acked.insert_one(pn);
            }
        }

        if newly_acked.is_empty() {
            return Ok(());
        }

        let mut ack_eliciting_acked = false;
        #[cfg(feature = "recv-ts")]
        let mut timestamps = ack.timestamps().iter().rev();
        #[cfg(feature = "recv-ts")]
        let mut next_ts = timestamps.next();

        // Take sent_packets temporarily to break the borrow conflict without heap-allocating a Vec
        // TODO(@bastienvty): allocate an empty SortedIndexBuffer, find a better way to break borrow conflict
        let mut sent_packets = mem::take(&mut pns.sent_packets);

        for packet in newly_acked.elts() {
            // As we took sent_packets out of the PNS above, we need to manually implement the PacketNumberSpace::take()
            // by removing the packet and checking if is greater than largest_ack_eliciting_sent
            let Some(info) = sent_packets.remove(packet) else {
                continue;
            };
            {
                let pns = self.pns_mut(space_id).unwrap();
                if !info.ack_eliciting && packet > pns.largest_ack_eliciting_sent {
                    pns.unacked_non_ack_eliciting_tail =
                        pns.unacked_non_ack_eliciting_tail.checked_sub(1).unwrap();
                }
            }
            if let Some(acked) = info.largest_acked {
                // Assume ACKs for all packets below the largest acknowledged in `packet` have
                // been received. This can cause the peer to spuriously retransmit if some of
                // our earlier ACKs were lost, but allows for simpler state tracking. See
                // discussion at
                // https://www.rfc-editor.org/rfc/rfc9000.html#name-limiting-ranges-by-tracking
                let acked_pns = self.pns_mut(space_id).unwrap();
                acked_pns.pending_acks.subtract_below(acked);
            }
            ack_eliciting_acked |= info.ack_eliciting;
            // safe: path verified active by process_decrypted_packet guard
            let path_data = self.path_data_mut(path_id);
            // Notify MTU discovery that a packet was acked, because it might be an MTU probe
            let mtu_updated = path_data.mtud.on_acked(space_id.space(), packet, info.size);
            if mtu_updated {
                path_data
                    .congestion
                    .on_mtu_update(path_data.mtud.current_mtu());
                self.reset_mtu_probe_timeout(now, path_id);
            }
            self.sync_black_hole_timer(path_id);

            // Notify ack frequency that a packet was acked, because it might contain an ACK_FREQUENCY frame
            self.ack_frequency.on_acked(packet);

            self.path_data_mut(path_id)
                .rate_sampler
                .update(now, packet, &info);

            // skip timestamps that are not for newly acked packet
            #[cfg(feature = "recv-ts")]
            let recv_ts = loop {
                let Some((pn, ts)) = &next_ts else {
                    break None;
                };
                if !matches!(space_id, SpaceId::Data(_)) {
                    return Err(TransportError::PROTOCOL_VIOLATION(
                        "timestamps in ack are only allowed in data space",
                    ));
                }
                if *pn == packet {
                    break Some(*ts << self.peer_params.receive_timestamps_exponent.into_inner());
                } else if *pn < packet {
                    next_ts = timestamps.next();
                } else {
                    break None;
                }
            };

            self.on_packet_acked(
                now,
                path_id,
                info,
                #[cfg(feature = "recv-ts")]
                recv_ts,
            );
        }

        // Restore sent_packets
        let pns = self.pns_mut(space_id).unwrap();
        pns.sent_packets = sent_packets;

        let largest_acked = pns.largest_acked_packet;
        let largest_acked_packet_sent = pns.largest_acked_packet_sent;
        let next_pn = pns.next_packet_number;

        let path_data = self.path_data_mut(path_id);
        let rtt = path_data.rtt;
        path_data.rate_sampler.generate(&rtt);

        let rtt = instant_saturating_sub(now, largest_acked_packet_sent);

        let path_data = self.path_data_mut(path_id);
        let rs = &mut path_data.rate_sampler;
        // TODO(@bastienvty): use also rate sample app limited (CCA look at both for diff reasons)?
        // let app_limited = path_data.app_limited || rs.is_app_limited();
        let app_limited = path_data.app_limited;
        path_data.congestion.on_end_acks_v2(
            now,
            rtt,
            ack_delay,
            app_limited,
            path_data.in_flight.bytes,
            largest_acked,
            rs,
        );

        if new_largest && ack_eliciting_acked {
            let path_data = self.path_data_mut(path_id);
            path_data.rtt.update(ack_delay, rtt);
            if path_data.first_packet_after_rtt_sample.is_none() {
                path_data.first_packet_after_rtt_sample = Some((space_id.space(), next_pn));
            }
        }

        // Must be called before crypto/pto_count are clobbered
        self.detect_lost_packets(now, space_id, true);

        let peer_validated = self.peer_completed_address_validation(path_id);
        let path_data = self.path_data_mut(path_id);
        if peer_validated {
            path_data.pto_count = 0;
        }

        let recover = peer_validated && path_data.recover_unreachable();

        // Explicit congestion notification
        if path_data.sending_ecn {
            if let Some(ecn) = ack.ecn {
                // We only examine ECN counters from ACKs that we are certain we received in transmit
                // order, allowing us to compute an increase in ECN counts to compare against the number
                // of newly acked packets that remains well-defined in the presence of arbitrary packet
                // reordering.
                if new_largest {
                    self.process_ecn(
                        now,
                        space_id,
                        newly_acked.len() as u64,
                        ecn,
                        largest_acked_packet_sent,
                    );
                }
            } else {
                // We always start out sending ECN, so any ack that doesn't acknowledge it disables it.
                debug!("ECN not acknowledged by peer");
                path_data.sending_ecn = false;
            }
        }

        if recover {
            tracing::debug!("Path {path_id} has been recovered");
            self.steering.on_path_usable_changed(path_id, true);
            self.reset_path_idle_timeout(now, path_id);
        }
        self.set_loss_detection_timer(now, path_id);
        Ok(())
    }

    /// Process a new ECN block from an in-order ACK
    fn process_ecn(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        newly_acked: u64,
        ecn: frame::EcnCounts,
        largest_sent_time: Instant,
    ) {
        if let Some(path) = self.paths.get_mut(space_id.path()) {
            let pns = match space_id {
                SpaceId::Data(_) => &mut path.pns,
                SpaceId::Initial | SpaceId::Handshake => {
                    match self.handshake.pns_mut(space_id.space()) {
                        Some(pns) => pns,
                        None => return,
                    }
                }
            };
            match pns.detect_ecn(newly_acked, ecn) {
                Err(e) => {
                    debug!("halting ECN due to verification failure: {}", e);
                    // Wipe out the existing value because it might be garbage and could interfere with
                    // future attempts to use ECN on new paths.
                    pns.ecn_feedback = frame::EcnCounts::ZERO;
                    path.data.active_mut().unwrap().sending_ecn = false;
                }
                Ok(false) => {
                    path.data.active_mut().unwrap().congested = false;
                }
                Ok(true) => {
                    path.stats.congestion_events += 1;
                    let path_data = path.data.active_mut().unwrap();
                    path_data.congested = true;
                    path_data.congestion.on_congestion_event_v2(
                        now,
                        largest_sent_time,
                        false,
                        0,
                        &mut path_data.rate_sampler,
                    );
                }
            }
        }
    }

    // Not timing-aware, so it's safe to call this for inferred acks, such as arise from
    // high-latency handshakes
    fn on_packet_acked(
        &mut self,
        now: Instant,
        path_id: PathId,
        info: SentPacket,
        #[cfg(feature = "recv-ts")] recv_ts: Option<u64>,
    ) {
        self.paths
            .get_mut(path_id)
            .unwrap() // safe because if we are here, the path exists for sure
            .remove_in_flight(&info);
        if info.ack_eliciting && self.path_data(path_id).challenge.is_none() {
            // Only pass ACKs to the congestion controller if we are not validating the current
            // path, so as to ignore any ACKs from older paths still coming in.
            let path_data = self.path_data_mut(path_id);
            // TODO(@bastienvty): same TODO as app_limited in on_end_acks_v2
            let app_limited = path_data.app_limited;
            path_data.congestion.on_ack_v2(
                now,
                info.time_sent,
                info.size.into(),
                app_limited,
                &path_data.rtt,
                #[cfg(feature = "recv-ts")]
                recv_ts,
            );
        }

        // Update state for confirmed delivery of frames
        if let Some(retransmits) = info.retransmits.get() {
            for (id, _) in retransmits.reset_stream.iter() {
                self.streams.reset_acked(*id);
            }
        }

        for frame in info.stream_frames {
            self.streams.received_ack_of(frame);
        }
    }

    fn set_key_discard_timer(&mut self, now: Instant, space: Space) {
        let start = if self.crypto.has_keys(EncryptionLevel::ZeroRtt) {
            now
        } else {
            self.crypto
                .prev_crypto
                .as_ref()
                .expect("no previous keys")
                .end_time
                .expect("update not acknowledged yet")
        };
        // "When this specification is used, endpoints SHOULD wait for at least
        // three times the largest Probe Timeout (PTO)"
        // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-15#section-2.5-3
        self.timers.set(
            Timer::Conn(ConnTimer::KeyDiscard),
            start + self.pto_max_path(space) * 3,
        );
    }

    /// Handle a [`BaseTimer::LossDetection`] timeout.
    ///
    /// This timer expires for two reasons:
    /// - An ACK-eliciting packet we sent should be considered lost.
    /// - The PTO may have expired and a tail-loss probe needs to be scheduled.
    ///
    /// The former needs us to schedule re-transmission of the lost data.
    ///
    /// The latter means we have not received an ACK for an ack-eliciting packet we sent
    /// within the PTO time-window. We need to schedule a tail-loss probe, an ack-eliciting
    /// packet, to try and elicit new acknowledgements. These new acknowledgements will
    /// indicate whether the previously sent packets were lost or not.
    fn on_loss_detection_timeout(&mut self, now: Instant, path_id: PathId) {
        if let Some((_, space_id)) = self.loss_time_and_space(path_id) {
            // Time threshold loss Detection
            self.detect_lost_packets(now, space_id, false);
            self.set_loss_detection_timer(now, path_id);
            return;
        }

        let (_, space_id) = match self.pto_time_and_space(now, path_id) {
            Some(x) => x,
            None => {
                error!("PTO expired while unset");
                return;
            }
        };
        let path_data = self.path_data(path_id);
        trace!(
            in_flight = path_data.in_flight.bytes,
            count = path_data.pto_count,
            %space_id,
            "PTO fired"
        );

        let count = match path_data.in_flight.ack_eliciting {
            // A PTO when we're not expecting any ACKs must be due to handshake anti-amplification
            // deadlock preventions
            0 => {
                debug_assert!(!self.peer_completed_address_validation(path_id));
                1
            }
            // Conventional loss probe
            _ => 2,
        };
        let Some(pns) = self.pns_mut(space_id) else {
            debug_assert!(false, "PTO fired for discarded space {space_id}");
            return;
        };
        pns.loss_probes = pns.loss_probes.saturating_add(count);
        self.check_pto_failure(now, path_id);
        self.set_loss_detection_timer(now, path_id);
    }

    fn check_pto_failure(&mut self, now: Instant, path_id: PathId) {
        let path = self.path_data_mut(path_id);
        path.pto_count = path.pto_count.saturating_add(1);
        let over_threshold = path
            .config
            .pto_failure_threshold
            .is_some_and(|v| v <= path.pto_count);
        // Only an established connection fails a path over: PTOs during the handshake are expected
        // (anti-amplification, retransmits) and do not mean the path is unreachable.
        if over_threshold && self.state.is_established() {
            self.fail_path_unreachable(now, path_id);
        }
    }

    fn fail_path_unreachable(&mut self, now: Instant, path_id: PathId) {
        // TODO(@bastienvty): what if only one path is still active?
        // Close the connection instead or don't trigger unreachable state
        let path = self.path_data_mut(path_id);
        if path.fail_unreachable() {
            let lost_mtu_probe = path.mtud.in_flight_mtu_probe();
            self.steering.on_path_usable_changed(path_id, false);
            self.events
                .push_back(Event::Path(PathEvent::Unreachable { id: path_id }));
            self.declare_lost_packets(now, path_id, lost_mtu_probe);
        }
    }

    fn handle_lost_packets(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        lost_packets: Vec<u64>,
        lost_send_time: Instant,
        lost_mtu_probe: Option<u64>,
        size_of_lost_packets: u64,
        in_persistent_congestion: bool,
    ) {
        // OnPacketsLost
        let path_id = space_id.path();
        if let Some(largest_lost) = lost_packets.last().cloned() {
            let old_bytes_in_flight = self.path_data(path_id).in_flight.bytes;

            // safe: path must exist if it has lost packets
            let path = self.paths.get_mut(path_id).unwrap();
            let largest_lost_sent = match space_id {
                SpaceId::Data(_) => &path.pns,
                SpaceId::Initial | SpaceId::Handshake => {
                    self.handshake.pns(space_id.space()).unwrap()
                }
            }
            .sent_packets
            .get(largest_lost)
            .unwrap()
            .time_sent;

            let path_stats = &mut path.stats;
            path_stats.lost_packets += lost_packets.len() as u64;
            path_stats.lost_bytes += size_of_lost_packets;
            trace!(
                "packets lost: {:?}, bytes lost: {}",
                lost_packets, size_of_lost_packets
            );

            for &packet in &lost_packets {
                let info = match space_id {
                    SpaceId::Data(_) => path.pns.take(packet),
                    SpaceId::Initial | SpaceId::Handshake => self
                        .handshake
                        .pns_mut(space_id.space())
                        .and_then(|pns| pns.take(packet)),
                }
                .unwrap(); // safe: lost_packets is populated just above
                self.config.qlog_sink.emit_packet_lost(
                    packet,
                    &info,
                    lost_send_time,
                    space_id.space(),
                    now,
                    self.handshake.orig_rem_cid,
                );
                let path_data = path.data.active_mut().unwrap();
                path_data.rate_sampler.on_packet_lost(packet, &info);
                path_data.remove_in_flight(&info);
                for frame in info.stream_frames {
                    self.streams.retransmit(frame);
                }

                self.spaces[space_id.space()].pending |= info.retransmits;
                path_data.mtud.on_non_probe_lost(packet, info.size);
            }

            let path_data = self.path_data_mut(path_id);
            path_data.mtud.black_hole_detected(now, path_data.rtt.get());
            self.sync_black_hole_timer(path_id);
            let path = self.paths.get_mut(path_id).unwrap();
            let path_data = path.data.active_mut().unwrap();

            // Don't apply congestion penalty for lost ack-only packets
            let lost_ack_eliciting = old_bytes_in_flight != path_data.in_flight.bytes;

            if lost_ack_eliciting {
                path_data.congested = true;
                path_data.congestion.on_congestion_event_v2(
                    now,
                    largest_lost_sent,
                    in_persistent_congestion,
                    size_of_lost_packets,
                    &mut path_data.rate_sampler,
                );
                path.stats.congestion_events += 1;
            } else {
                path_data.congested = false;
            }
        }

        // Handle a lost MTU probe
        if let Some(packet) = lost_mtu_probe {
            let path = self
                .paths
                .get_mut(path_id)
                .expect("lost MTU probe for unknown path");
            // safe: lost_mtu_probe is omitted from lost_packets, and therefore must not have been removed yet
            let info = path.pns.take(packet).unwrap();

            path.remove_in_flight(&info);
            path.data.active_mut().unwrap().mtud.on_probe_lost();
            path.stats.lost_plpmtud_probes += 1;
            self.reset_mtu_probe_timeout(now, path_id);
        }
    }

    /// Detect any lost packets
    ///
    /// There are two cases in which we detect lost packets:
    ///
    /// - We received an ACK packet.
    /// - The [`BaseTimer::LossDetection`] timer expired. So there is an un-acknowledged packet
    ///   that was followed by an acknowleged packet. The loss timer for this
    ///   un-acknowledged packet expired and we need to detect that packet as lost.
    ///
    /// Packets are lost if they are both (See RFC9002 §6.1):
    ///
    /// - Unacknowledged, in flight and sent prior to an acknowledged packet.
    /// - Old enough by either:
    ///   - Having a packet number [`TransportConfig::packet_threshold`] lower then the last
    ///     acknowledged packet.
    ///   - Being sent [`TransportConfig::time_threshold`] * RTT in the past.
    #[hotpath::measure]
    fn detect_lost_packets(&mut self, now: Instant, space_id: SpaceId, due_to_ack: bool) {
        let mut lost_packets = Vec::<u64>::new();
        let mut lost_mtu_probe = None;
        let path_id = space_id.path();
        // safe: called from on_ack_received or on_loss_detection_timeout, path always active
        let path_data = self.path_data(path_id);
        let in_flight_mtu_probe = path_data.mtud.in_flight_mtu_probe();
        let rtt = path_data.rtt.conservative();
        let first_packet_after_rtt_sample = path_data.first_packet_after_rtt_sample;
        let loss_delay = cmp::max(rtt.mul_f32(self.config.time_threshold), TIMER_GRANULARITY);

        // InPersistentCongestion: Determine if all packets in the time period before the newest
        // lost packet, including the edges, are marked lost. PTO computation must always
        // include max ACK delay, i.e. operate as if in Data space (see RFC9001 §7.6.1).
        let congestion_period =
            self.pto(SpaceId::Data(path_id)) * self.config.persistent_congestion_threshold;
        let mut persistent_congestion_start: Option<Instant> = None;
        let mut prev_packet = None;
        let mut in_persistent_congestion = false;
        let packet_threshold = self.config.packet_threshold as u64;

        // Packets sent before this time are deemed lost.
        let lost_send_time = now.checked_sub(loss_delay).unwrap();
        // safe: only called for live spaces
        let pns = self.pns_mut(space_id).unwrap();
        pns.loss_time = None;
        let largest_acked_packet = pns.largest_acked_packet.unwrap();

        let mut size_of_lost_packets = 0u64;

        for (packet, info) in pns.sent_packets.iter_range(0..largest_acked_packet) {
            if prev_packet != Some(packet.wrapping_sub(1)) {
                // An intervening packet was acknowledged
                persistent_congestion_start = None;
            }

            if info.time_sent <= lost_send_time || largest_acked_packet >= packet + packet_threshold
            {
                if Some(packet) == in_flight_mtu_probe {
                    // Lost MTU probes are not included in `lost_packets`, because they should not
                    // trigger a congestion control response
                    lost_mtu_probe = in_flight_mtu_probe;
                } else {
                    lost_packets.push(packet);
                    size_of_lost_packets += info.size as u64;
                    if info.ack_eliciting && due_to_ack {
                        match persistent_congestion_start {
                            // Two ACK-eliciting packets lost more than congestion_period apart, with no
                            // ACKed packets in between
                            Some(start) if info.time_sent - start > congestion_period => {
                                in_persistent_congestion = true;
                            }
                            // Persistent congestion must start after the first RTT sample
                            None if first_packet_after_rtt_sample
                                .is_some_and(|x| x < (space_id.space(), packet)) =>
                            {
                                persistent_congestion_start = Some(info.time_sent);
                            }
                            _ => {}
                        }
                    }
                }
            } else {
                let next_loss_time = info.time_sent + loss_delay;
                pns.loss_time = Some(
                    pns.loss_time
                        .map_or(next_loss_time, |x| cmp::min(x, next_loss_time)),
                );
                persistent_congestion_start = None;
            }

            prev_packet = Some(packet);
        }

        self.handle_lost_packets(
            now,
            space_id,
            lost_packets,
            lost_send_time,
            lost_mtu_probe,
            size_of_lost_packets,
            in_persistent_congestion,
        );
    }

    fn declare_lost_packets(&mut self, now: Instant, path_id: PathId, lost_mtu_probe: Option<u64>) {
        let mut size_of_lost_packets = 0u64;
        let lost_packets: Vec<_> = self
            .paths
            .get(path_id)
            .unwrap()
            .pns
            .sent_packets
            .iter()
            .filter(|(pn, _)| Some(*pn) != lost_mtu_probe)
            .map(|(pn, info)| {
                size_of_lost_packets += info.size as u64;
                pn
            })
            .collect();

        if !lost_packets.is_empty() {
            trace!(
                ?path_id,
                count = lost_packets.len(),
                lost_bytes = size_of_lost_packets,
                "packets lost on path abandon"
            );

            // TODO(@bastienvty): using `now` is an inaccuracy here, but there is no meaningful time-threshold
            // (`qlog::PacketLostTrigger`) for a packet lost due to path abandonment yet for qlog-0.15.2.
            // However, an `Unknown` trigger was added in later qlog drafts:
            // https://github.com/cloudflare/quiche/commit/339a782aa44fd430bd513d2d67b3f29533946b10
            self.handle_lost_packets(
                now,
                SpaceId::Data(path_id),
                lost_packets,
                now,
                lost_mtu_probe,
                size_of_lost_packets,
                false,
            );
        }
    }

    /// Returns the earliest time packets should be declared lost for all live spaces on
    /// a path.
    ///
    /// If a path has an acknowledged packet with any prior un-acknowledged packets, the
    /// earliest un-acknowledged packet can be declared lost after a timeout has elapsed.
    /// The time returned is when this packet should be declared lost.
    fn loss_time_and_space(&self, path_id: PathId) -> Option<(Instant, SpaceId)> {
        self.live_spaces(path_id)
            .filter_map(|space_id| {
                let time = self.pns(space_id)?.loss_time?;
                Some((time, space_id))
            })
            .min_by_key(|&(time, _)| time)
    }

    /// Returns the earliest next PTO should fire for all live spaces on a path.
    fn pto_time_and_space(&self, now: Instant, path_id: PathId) -> Option<(Instant, SpaceId)> {
        let path = self.paths.get(path_id)?;
        let data = path.data.active()?;
        // TODO(@bastienvty): nit -> 2u32^n === 1u32 -> `1u32 << data.pto_count.min(MAX_BACKOFF_EXPONENT)`
        let backoff = 2u32.pow(data.pto_count.min(MAX_BACKOFF_EXPONENT));
        let mut duration: Duration = data.rtt.pto_base() * backoff;

        if data.in_flight.ack_eliciting == 0 {
            // Anti-amplification deadlock prevention, which only arises during the
            // handshake and therefore on the initial path
            debug_assert!(!self.peer_completed_address_validation(path_id));
            let space_id = match self.highest_space {
                Space::Handshake => SpaceId::Handshake,
                _ => SpaceId::Initial,
            };
            return Some((now + duration, space_id));
        }

        let mut result = None;
        for space_id in self.live_spaces(path_id) {
            // safe: `live_spaces` only yields spaces whose PNS exists
            let pns = self.pns(space_id).unwrap();
            if !pns.has_in_flight() {
                continue;
            }
            if matches!(space_id, SpaceId::Data(_)) {
                // Skip ApplicationData until handshake completes.
                if self.is_handshaking() {
                    return result;
                }
                // Include max_ack_delay and backoff for ApplicationData.
                duration += self.ack_frequency.max_ack_delay_for_pto() * backoff;
            }
            let last_ack_eliciting = match pns.time_of_last_ack_eliciting_packet {
                Some(time) => time,
                None => continue,
            };
            let pto = last_ack_eliciting + duration;
            if result.map_or(true, |(earliest_pto, _)| pto < earliest_pto) {
                result = Some((pto, space_id));
            }
        }
        result
    }

    fn peer_completed_address_validation(&self, path_id: PathId) -> bool {
        if self.side.is_server() || self.state.is_closed() {
            return true;
        }
        // The server is guaranteed to have validated our address if any of our handshake or 1-RTT
        // packets are acknowledged or we've seen HANDSHAKE_DONE and discarded handshake keys.
        self.handshake
            .pns(Space::Handshake)
            .map_or(false, |pns| pns.largest_acked_packet.is_some())
            || self
                .paths
                .get(path_id)
                .map_or(false, |p| p.pns.largest_acked_packet.is_some())
            || (self.crypto.has_keys(EncryptionLevel::OneRtt)
                && !self.crypto.has_keys(EncryptionLevel::Handshake))
    }

    /// Resets the the [`BaseTimer::LossDetection`] timer to the next instant it may be needed
    ///
    /// The timer must fire if either:
    /// - An ack-eliciting packet we sent needs to be declared lost.
    /// - A tail-loss probe needs to be sent.
    ///
    /// See [`Connection::on_loss_detection_timeout`] for details.
    fn set_loss_detection_timer(&mut self, now: Instant, path_id: PathId) {
        if self.state.is_closed() {
            // No loss detection takes place on closed connections, and `close_common` already
            // stopped time timer. Ensure we don't restart it inadvertently, e.g. in response to a
            // reordered packet being handled by state-insensitive code.
            return;
        }

        if let Some((loss_time, _)) = self.loss_time_and_space(path_id) {
            // Time threshold loss detection.
            self.timers
                .set((path_id, BaseTimer::LossDetection), loss_time);
            return;
        }

        let path_data = self.path_data(path_id);
        if path_data.anti_amplification_blocked(1) {
            // We wouldn't be able to send anything, so don't bother.
            self.timers.stop((path_id, BaseTimer::LossDetection));
            return;
        }

        if path_data.in_flight.ack_eliciting == 0 && self.peer_completed_address_validation(path_id)
        {
            // There is nothing to detect lost, so no timer is set. However, the client needs to arm
            // the timer if the server might be blocked by the anti-amplification limit.
            self.timers.stop((path_id, BaseTimer::LossDetection));
            return;
        }

        // Determine which PN space to arm PTO for.
        // Calculate PTO duration
        self.timers.set_or_stop(
            (path_id, BaseTimer::LossDetection),
            self.pto_time_and_space(now, path_id).map(|(t, _)| t),
        );
    }

    /// Probe Timeout
    ///
    /// The PTO is logically the time in which you'd expect to receive an acknowledgement
    /// for a packet. So approximately RTT + max_ack_delay.
    fn pto(&self, space_id: SpaceId) -> Duration {
        let max_ack_delay = match space_id {
            SpaceId::Initial | SpaceId::Handshake => Duration::ZERO,
            SpaceId::Data(_) => self.ack_frequency.max_ack_delay_for_pto(),
        };
        self.path_data(space_id.path()).rtt.pto_base() + max_ack_delay
    }

    fn pto_max_path(&self, space: Space) -> Duration {
        match space {
            Space::Initial | Space::Handshake => Duration::ZERO,
            Space::Data => self
                .active_paths()
                .map(|(path_id, _)| self.pto(SpaceId::Data(path_id)))
                .max()
                .expect("at least one path should exists"),
        }
    }

    /// Drops the path state, declaring any remaining in-flight packets as lost
    fn drop_path_state(&mut self, path_id: PathId, now: Instant) {
        if self.abandoned_paths.contains(&path_id) {
            return;
        }
        if let Some(path) = self.paths.get(path_id) {
            let path_stats = Box::new(PathStats::from(path));
            let data = match path.data.active() {
                Some(data) => data,
                None => return,
            };
            let lost_mtu_probe = data.mtud.in_flight_mtu_probe();
            self.declare_lost_packets(now, path_id, lost_mtu_probe);

            self.events.push_back(Event::Path(PathEvent::Abandoned {
                id: path_id,
                path_stats,
            }));
        }

        self.timers.stop_per_path(path_id);
        self.endpoint_events
            .push_back(EndpointEventInner::ClosePath(path_id));

        // Groups carrying on this path fail over to a lower-priority candidate once it is gone,
        // possibly one with a smaller MTU. Capture them before the removal so their now-oversized
        // datagrams can be dropped against the new carrying set below.
        let failed_over: Vec<usize> = self.steering.carrying_groups(path_id).collect();
        let emptied = self.steering.remove_path(path_id);
        self.streams.stop_members_of(&emptied);
        // A group left without any candidate can never transmit again, so drop its queued
        // datagrams to reclaim their buffer space
        for group in &emptied {
            self.datagrams.discard_group(*group);
        }
        // Failover onto a lower-MTU candidate can leave datagrams the new carrying path cannot
        // send; drop them so a too-big head cannot block the group's queue.
        self.drop_oversized_datagrams(&failed_over);
        self.paths.remove(path_id);
        self.abandoned_paths.insert(path_id);
    }

    /// Drop datagrams that no longer fit any carrying path of the given groups
    ///
    /// Called after a group's carrying set may have shrunk, whether by a path MTU reduction or a
    /// failover onto a lower-MTU candidate. For each group, datagrams larger than the most generous
    /// remaining carrying path are dropped, so a too-big head cannot block the group's queue. A
    /// group left with no carrying path is untouched, so its datagrams wait for a path to resume,
    /// matching the suspended-group fallback in datagram admission.
    fn drop_oversized_datagrams(&mut self, groups: &[usize]) {
        for &gi in groups {
            let limit = self
                .steering
                .carrying_set(gi)
                .iter()
                .filter_map(|&p| self.datagram_max_size(Some(p)))
                .max();
            if let Some(limit) = limit {
                self.datagrams
                    .drop_oversized_in_group(GroupId(gi as u32), limit);
            }
        }
    }

    fn on_packet_authenticated(
        &mut self,
        now: Instant,
        space_id: SpaceId,
        ecn: Option<EcnCodepoint>,
        packet: Option<u64>,
        spin: bool,
        is_1rtt: bool,
    ) {
        let path_id = space_id.path();
        self.total_authed_packets += 1;
        self.reset_keep_alive(now, path_id);
        self.reset_idle_timeout(now, space_id.space());
        self.permit_idle_reset = true;
        self.reset_path_idle_timeout(now, path_id);
        // safe: we know for sure the path exists if we're processing a packet for it
        let path = self.paths.get_mut(path_id).unwrap();
        path.permit_idle_reset = true;
        path.receiving_ecn |= ecn.is_some();
        if let Some(x) = ecn {
            // safe: the packet was just authenticated, so its space is live
            let pns = self.pns_mut(space_id).unwrap();
            pns.ecn_counters += x;

            if x.is_ce() {
                pns.pending_acks.set_immediate_ack_required();
            }
        }

        let packet = match packet {
            Some(x) => x,
            None => return,
        };
        if self.side.is_server() {
            if self.crypto.has_keys(EncryptionLevel::Initial) && space_id == SpaceId::Handshake {
                // A server stops sending and processing Initial packets when it receives its first Handshake packet.
                self.discard_space(now, Space::Initial);
            }
            if self.crypto.has_keys(EncryptionLevel::ZeroRtt) && is_1rtt {
                // Discard 0-RTT keys soon after receiving a 1-RTT packet
                self.set_key_discard_timer(now, space_id.space())
            }
        }

        #[cfg(feature = "recv-ts")]
        if let Some(ack_timestamp_builder) =
            self.path_data_mut(path_id).ack_timestamp_builder.as_mut()
        {
            if matches!(space_id, SpaceId::Data(_)) {
                ack_timestamp_builder.on_recv(packet, now);
            }
        }

        let pns = self.pns_mut(space_id).unwrap();
        pns.pending_acks.insert_one(packet, now);
        if pns.largest_rx_packet.is_none_or(|rx| packet >= rx) {
            pns.largest_rx_packet = Some(packet);
            // Update outgoing spin bit, inverting iff we're the client
            self.spin = self.side.is_client() ^ spin;
        }

        self.config.qlog_sink.emit_packet_received(
            packet,
            space_id.space(),
            !is_1rtt,
            now,
            self.handshake.orig_rem_cid,
        );
    }

    // TODO(@bastienvty): How to handle idle paths? Draft says that there is no idle timeout for paths
    // Need some strategy along with keep-alives on how to handle them
    // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-15#name-idle-timeout-and-keep-alive
    // Idea would be to probe a path if it is unused for a while before reusing it
    fn reset_idle_timeout(&mut self, now: Instant, space: Space) {
        let timeout = match self.idle_timeout {
            None => return,
            Some(dur) => dur,
        };
        if self.state.is_closed() {
            self.timers.stop(Timer::Conn(ConnTimer::Idle));
            return;
        }
        let dt = cmp::max(timeout, 3 * self.pto_max_path(space));
        self.timers.set(Timer::Conn(ConnTimer::Idle), now + dt);
    }

    fn reset_path_idle_timeout(&mut self, now: Instant, path_id: PathId) {
        if !self.state.is_established() {
            return;
        }
        let deadline = self.path_ref(path_id).and_then(|p| {
            if !p.is_validated() || p.is_backup(self.side()) {
                return None;
            }
            p.config.max_idle_timeout
        });
        self.timers
            .set_or_stop((path_id, TrafficTimer::Idle), deadline.map(|m| now + m));
    }

    /// Resets both the [`ConnTimer::KeepAlive`] and [`TrafficTimer::KeepAlive`] timers
    fn reset_keep_alive(&mut self, now: Instant, path_id: PathId) {
        if !self.state.is_established() {
            return;
        }

        self.timers.set_or_stop(
            Timer::Conn(ConnTimer::KeepAlive),
            self.config
                .keep_alive_interval
                .map(|interval| now + interval),
        );

        let interval = self.path_ref(path_id).and_then(|p| {
            if !p.is_validated() || p.is_backup(self.side()) {
                return None;
            }
            p.config.keep_alive_interval
        });

        self.timers.set_or_stop(
            (path_id, TrafficTimer::KeepAlive),
            interval.map(|it| now + it),
        );
    }

    fn reset_mtu_probe_timeout(&mut self, now: Instant, path_id: PathId) {
        if !self.state.is_established() {
            return;
        }
        let deadline = self.path_ref(path_id).and_then(|p| {
            if !p.is_validated() || p.is_backup(self.side()) {
                return None;
            }
            p.mtud.next_probe_at(now)
        });
        self.timers
            .set_or_stop((path_id, TrafficTimer::MtuProbe), deadline);
    }

    /// Reset the CID retirement timer for a specific path
    ///
    /// Updating the `PushNewCid` timer for the given path based on the next
    /// CID expiration timeout. If there are CIDs that need to be retired for this path,
    /// it sets the timer to trigger when the next CID should expire.
    ///
    /// The caller MUST ensure that `local_cid_state` contains an entry for `path_id`
    /// before calling this function. Otherwise, it will panic.
    fn reset_cid_retirement(&mut self, path_id: PathId) {
        if let Some(t) = self
            .paths
            .get_mut(path_id)
            .unwrap()
            .local_cid
            .next_timeout()
        {
            self.timers.set((path_id, BaseTimer::PushNewCid), t);
        }
    }

    /// Handle the already-decrypted first packet from the client
    ///
    /// Decrypting the first packet in the `Endpoint` allows stateless packet handling to be more
    /// efficient.
    pub(crate) fn handle_first_packet(
        &mut self,
        now: Instant,
        addresses: FourTuple,
        ecn: Option<EcnCodepoint>,
        packet_number: u64,
        packet: InitialPacket,
        remaining: Option<BytesMut>,
    ) -> Result<(), ConnectionError> {
        let span = trace_span!("first recv");
        let _guard = span.enter();
        debug_assert!(self.side.is_server());
        let len = packet.header_data.len() + packet.payload.len();
        let path_id = PathId::INITIAL;
        self.path_data_mut(path_id).total_recvd = len as u64;

        match self.state.as_handshake_mut() {
            Some(state) => {
                state.expected_token = packet.header.token.clone();
            }
            None => unreachable!("first packet must be delivered in Handshake state"),
        }

        self.on_packet_authenticated(
            now,
            SpaceId::new(Space::Initial, path_id),
            ecn,
            Some(packet_number),
            false,
            false,
        );

        self.process_decrypted_packet(now, addresses, path_id, Some(packet_number), packet.into())?;
        if let Some(data) = remaining {
            self.handle_coalesced(now, addresses.remote, path_id, ecn, data);
        }

        // safe as there is for sure a path with ID 0 during the handshake
        let path = self
            .paths
            .get_mut(path_id)
            .unwrap()
            .data
            .active_mut()
            .unwrap();
        self.config.qlog_sink.emit_recovery_metrics(
            path.pto_count,
            path,
            now,
            self.handshake.orig_rem_cid,
        );

        Ok(())
    }

    fn init_0rtt(&mut self) {
        let (header, packet) = match self.crypto.session.early_crypto() {
            Some(x) => x,
            None => return,
        };
        if self.side.is_client() {
            match self.crypto.session.transport_parameters() {
                Ok(params) => {
                    let params = params
                        .expect("crypto layer didn't supply transport parameters with ticket");
                    // Certain values must not be cached
                    let params = TransportParameters {
                        initial_src_cid: None,
                        original_dst_cid: None,
                        preferred_address: None,
                        retry_src_cid: None,
                        stateless_reset_token: None,
                        min_ack_delay: None,
                        ack_delay_exponent: TransportParameters::default().ack_delay_exponent,
                        max_ack_delay: TransportParameters::default().max_ack_delay,
                        initial_max_path_id: None,
                        ..params
                    };
                    self.set_peer_params(params);
                }
                Err(e) => {
                    error!("session ticket has malformed transport parameters: {}", e);
                    return;
                }
            }
        }
        trace!("0-RTT enabled");
        self.crypto.enable_zero_rtt(header, packet);
    }

    fn read_crypto(
        &mut self,
        space: Space,
        crypto: &Crypto,
        payload_len: usize,
    ) -> Result<(), TransportError> {
        let expected = if !self.state.is_handshake() {
            Space::Data
        } else if self.highest_space == Space::Initial {
            Space::Initial
        } else {
            // On the server, self.highest_space can be Data after receiving the client's first
            // flight, but we expect Handshake CRYPTO until the handshake is complete.
            Space::Handshake
        };
        // We can't decrypt Handshake packets when highest_space is Initial, CRYPTO frames in 0-RTT
        // packets are illegal, and we don't process 1-RTT packets until the handshake is
        // complete. Therefore, we will never see CRYPTO data from a later-than-expected space.
        debug_assert!(space <= expected, "received out-of-order CRYPTO data");

        let end = crypto.offset + crypto.data.len() as u64;
        if space < expected && end > self.crypto.spaces[space].stream.bytes_read() {
            warn!(
                "received new {:?} CRYPTO data when expecting {:?}",
                space, expected
            );
            return Err(TransportError::PROTOCOL_VIOLATION(
                "new data at unexpected encryption level",
            ));
        }

        let crypto_space = &mut self.crypto.spaces[space];
        let max = end.saturating_sub(crypto_space.stream.bytes_read());
        if max > self.config.crypto_buffer_size as u64 {
            return Err(TransportError::CRYPTO_BUFFER_EXCEEDED(""));
        }

        crypto_space
            .stream
            .insert(crypto.offset, crypto.data.clone(), payload_len);
        while let Some(chunk) = crypto_space.stream.read(usize::MAX, true) {
            trace!("consumed {} CRYPTO bytes", chunk.bytes.len());
            if self.crypto.session.read_handshake(&chunk.bytes)? {
                self.events.push_back(Event::HandshakeDataReady);
            }
        }

        Ok(())
    }

    fn write_crypto(&mut self) {
        loop {
            let space = self.highest_space;
            let mut outgoing = Vec::new();
            if let Some(crypto) = self.crypto.session.write_handshake(&mut outgoing) {
                match space {
                    Space::Initial => {
                        self.upgrade_crypto(Space::Handshake, crypto);
                    }
                    Space::Handshake => {
                        self.upgrade_crypto(Space::Data, crypto);
                    }
                    _ => unreachable!("got updated secrets during 1-RTT"),
                }
            }
            if outgoing.is_empty() {
                if space == self.highest_space {
                    break;
                } else {
                    // Keys updated, check for more data to send
                    continue;
                }
            }
            let offset = self.crypto.spaces[space].offset;
            let outgoing = Bytes::from(outgoing);
            if let Some(state) = self.state.as_handshake_mut() {
                if space == Space::Initial && offset == 0 && self.side.is_client() {
                    state.client_hello = Some(outgoing.clone());
                }
            }
            self.crypto.spaces[space].offset += outgoing.len() as u64;
            trace!("wrote {} {:?} CRYPTO bytes", outgoing.len(), space);
            self.spaces[space].pending.crypto.push_back(Crypto {
                offset,
                data: outgoing,
            });
        }
    }

    /// Switch to stronger cryptography during handshake
    fn upgrade_crypto(&mut self, space: Space, crypto: Keys) {
        self.crypto.upgrade_keys(space, crypto);
        debug_assert!(space as usize > self.highest_space as usize);
        self.highest_space = space;
        if space == Space::Data && self.side.is_client() {
            // Discard 0-RTT keys because 1-RTT keys are available.
            self.crypto.discard_zero_rtt();
        }
        self.debug_assert_keys_imply_pns();
    }

    fn discard_space(&mut self, now: Instant, space: Space) {
        debug_assert!(space != Space::Data);
        trace!("discarding {:?} keys", space);
        // #[cfg(feature = "recv-ts")]
        // if let Some(ack_recv_timestamp) = self.path.ack_timestamp_builder.as_mut() {
        //     ack_recv_timestamp.clear();
        //     self.path.ack_recv_timestamps.as_mut().unwrap().clear();
        // }
        if space == Space::Initial {
            // No longer needed
            if let ConnectionSide::Client { token, .. } = &mut self.side {
                *token = Bytes::new();
            }
        }
        self.crypto.discard_keys(space);
        // Only initial path is used for Initial and Handshake spaces
        let pns = self
            .handshake
            .discard(space)
            .expect("handshake space discarded twice");
        let path_id = PathId::INITIAL;
        let path = self
            .paths
            .get_mut(path_id)
            .expect("Initial path closed before handshake is completed");
        for (_, packet) in pns.sent_packets.into_iter() {
            path.remove_in_flight(&packet)
        }
        self.debug_assert_keys_imply_pns();
        self.set_loss_detection_timer(now, path_id)
    }

    /// Rebuild the Initial space after a Retry packet
    fn reset_initial_state(
        &mut self,
        rem_cid: ConnectionId,
        next_packet_number: u64,
        crypto_offset: u64,
        now: Instant,
    ) {
        self.handshake.retry(next_packet_number, now, &mut self.rng);
        self.crypto
            .reset_initial(&rem_cid, self.side.side(), crypto_offset);
        self.debug_assert_keys_imply_pns();
    }

    fn handle_coalesced(
        &mut self,
        now: Instant,
        remote: SocketAddr,
        path_id: PathId,
        ecn: Option<EcnCodepoint>,
        data: BytesMut,
    ) {
        let path_data = self.path_data_mut(path_id);
        let local = path_data.addresses.local;
        path_data.total_recvd = path_data.total_recvd.saturating_add(data.len() as u64);
        let mut remaining = Some(data);
        let (cid_len, _) = self.cid_config().expect("no local CID states");

        while let Some(data) = remaining {
            match PartialDecode::new(
                data,
                &FixedLengthConnectionIdParser::new(cid_len),
                &[self.version],
                self.endpoint_config.grease_quic_bit,
            ) {
                Ok((partial_decode, rest)) => {
                    remaining = rest;
                    self.handle_decode(
                        now,
                        FourTuple { remote, local },
                        path_id,
                        ecn,
                        partial_decode,
                    );
                }
                Err(e) => {
                    trace!("malformed header: {}", e);
                    return;
                }
            }
        }
    }

    #[hotpath::measure]
    fn handle_decode(
        &mut self,
        now: Instant,
        addresses: FourTuple,
        path_id: PathId,
        ecn: Option<EcnCodepoint>,
        partial_decode: PartialDecode,
    ) {
        if let Some(decoded) = self.crypto.unprotect_header(
            partial_decode,
            self.paths.get(path_id).and_then(|p| p.token()),
        ) {
            self.handle_packet(
                now,
                addresses,
                path_id,
                ecn,
                decoded.packet,
                decoded.stateless_reset,
            );
        }
    }

    fn handle_packet(
        &mut self,
        now: Instant,
        addresses: FourTuple,
        path_id: PathId,
        ecn: Option<EcnCodepoint>,
        packet: Option<Packet>,
        stateless_reset: bool,
    ) {
        let remote = addresses.remote;
        let local = addresses.local;
        self.stats.udp_rx.ios += 1;
        if let Some(ref packet) = packet {
            trace!(
                "got {:?} packet ({} bytes) from {} using id {}",
                packet.header.space(),
                packet.payload.len() + packet.header_data.len(),
                remote,
                packet.header.dst_cid(),
            );
        }

        if self.is_handshaking() {
            if path_id != PathId::INITIAL {
                // Handshake packets must be sent on the INITIAL path
                debug!("discarding multipath packet during handshake");
                return;
            }
            if remote != self.path_data(path_id).addresses.remote {
                debug!("discarding packet with unexpected remote during handshake");
                return;
            }
        }

        if let Some(path) = self.path_mut(path_id) {
            if path.addresses.local.ip().is_unspecified() && !local.ip().is_unspecified() {
                path.addresses.local = local;
            }
        }

        let decrypted = match packet {
            None => Err(None),
            Some(mut packet) => self
                .decrypt_packet(now, path_id, &mut packet)
                .map(move |number| (packet, number)),
        };
        let result = match decrypted {
            _ if stateless_reset => {
                debug!("got stateless reset");
                Err(ConnectionError::Reset)
            }
            Err(Some(e)) => {
                warn!("illegal packet: {} for path {}", e, path_id);
                Err(e.into())
            }
            Err(None) => {
                trace!("failed to authenticate packet for path {}", path_id);
                self.authentication_failures += 1;
                let integrity_limit = self.crypto.integrity_limit(self.highest_space).unwrap();
                if self.authentication_failures > integrity_limit {
                    Err(TransportError::AEAD_LIMIT_REACHED("integrity limit violated").into())
                } else {
                    return;
                }
            }
            Ok((packet, number)) => {
                let span = match number {
                    Some(pn) => {
                        trace_span!("recv", space = ?packet.header.space(), %path_id, pn)
                    }
                    None => trace_span!("recv", space = ?packet.header.space(), %path_id),
                };
                let _guard = span.enter();

                let is_duplicate = |n| {
                    if let Some(pns) = self.pns_mut(SpaceId::new(packet.header.space(), path_id)) {
                        pns.dedup.insert(n)
                    } else {
                        false
                    }
                };
                if number.is_some_and(is_duplicate) {
                    trace!("discarding possible duplicate packet for path {}", path_id);
                    return;
                } else if self.state.is_handshake() && packet.header.is_short() {
                    // TODO: SHOULD buffer these to improve reordering tolerance.
                    trace!("dropping short packet during handshake");
                    return;
                } else {
                    if let Header::Initial(InitialHeader { ref token, .. }) = packet.header {
                        if let Some(hs) = self.state.as_handshake() {
                            if self.side.is_server() && token != &hs.expected_token {
                                // Clients must send the same retry token in every Initial. Initial
                                // packets can be spoofed, so we discard rather than killing the
                                // connection.
                                warn!("discarding Initial with invalid retry token");
                                return;
                            }
                        }
                    }

                    if !self.state.is_closed() {
                        let spin = match packet.header {
                            Header::Short { spin, .. } => spin,
                            _ => false,
                        };

                        // Create a new path if this is the first packet from a client and if its path ID is higher than 0
                        if self.side().is_server() && !self.abandoned_paths.contains(&path_id) {
                            // Server cannot "guess" the config of the path opened by the client, this is a local-scoped
                            // decision. It will use the default `PathConfig`
                            self.ensure_path(path_id, local, remote, now, None, number);
                        }

                        if self.path_ref(path_id).is_some() {
                            self.on_packet_authenticated(
                                now,
                                SpaceId::new(packet.header.space(), path_id),
                                ecn,
                                number,
                                spin,
                                packet.header.is_1rtt(),
                            );
                        }
                    }

                    self.process_decrypted_packet(now, addresses, path_id, number, packet)
                }
            }
        };

        // State transitions for error cases
        if let Err(conn_err) = result {
            match conn_err {
                ConnectionError::ApplicationClosed(reason) => self.close_inner(now, reason, false),
                ConnectionError::ConnectionClosed(reason) => self.close_inner(now, reason, false),
                err @ (ConnectionError::Reset
                | ConnectionError::TransportError(TransportError {
                    code: TransportErrorCode::AEAD_LIMIT_REACHED,
                    ..
                })) => self.drained(Some(err)),
                ConnectionError::TimedOut => {
                    unreachable!("timeouts aren't generated by packet processing");
                }
                ConnectionError::TransportError(err) => {
                    debug!("closing connection due to transport error: {}", err);
                    self.close_inner(now, err, false);
                }
                err @ ConnectionError::VersionMismatch => self.draining(now, Some(err)),
                ConnectionError::LocallyClosed => {
                    unreachable!("LocallyClosed isn't generated by packet processing");
                }
                ConnectionError::CidsExhausted => {
                    unreachable!("CidsExhausted isn't generated by packet processing");
                }
            };
        }

        // Transmit CONNECTION_CLOSE if necessary
        if self.state.as_type() == StateType::Closed {
            if let Some(data) = self.path_ref(path_id) {
                self.close = remote == data.addresses.remote;
            }
        }
    }

    fn process_decrypted_packet(
        &mut self,
        now: Instant,
        addresses: FourTuple,
        path_id: PathId,
        number: Option<u64>,
        packet: Packet,
    ) -> Result<(), ConnectionError> {
        if self.path_ref(path_id).is_none() {
            // If the path is unknown or not yet active (Pending), we can't process the packet
            trace!(%path_id, ?number, "discarding packet for non-existent or inactive path");
            return Ok(());
        }

        let state = match self.state.as_type() {
            StateType::Established => {
                match packet.header.space() {
                    Space::Data => {
                        self.process_payload(now, addresses, path_id, number.unwrap(), packet)?
                    }
                    _ if packet.header.has_frames() => self.process_early_payload(now, packet)?,
                    _ => {
                        trace!("discarding unexpected pre-handshake packet");
                    }
                }
                return Ok(());
            }
            StateType::Closed => {
                #[cfg(feature = "recv-ts")]
                let ack_has_timestamps = packet.header.is_1rtt()
                    && self.peer_params.max_receive_timestamps_per_ack.is_some();

                for result in frame::Iter::new(
                    packet.payload.freeze(),
                    #[cfg(feature = "recv-ts")]
                    ack_has_timestamps,
                )? {
                    let frame = match result {
                        Ok(frame) => frame,
                        Err(err) => {
                            debug!("frame decoding error: {err:?}");
                            continue;
                        }
                    };

                    if let Frame::Padding = frame {
                        continue;
                    };

                    self.paths
                        .get_mut(path_id)
                        .map(|p| p.stats.frame_rx.record(frame.ty()));

                    if let Frame::Close(_) = frame {
                        trace!("draining");
                        self.draining(now, None);
                        break;
                    }
                }
                return Ok(());
            }
            StateType::Draining | StateType::Drained => return Ok(()),
            // safe: the state is guaranteed to be Handshake
            StateType::Handshake => self.state.as_handshake_mut().unwrap(),
        };

        match packet.header {
            Header::Retry {
                src_cid: rem_cid, ..
            } => {
                if self.side.is_server() {
                    return Err(TransportError::PROTOCOL_VIOLATION("client sent Retry").into());
                }

                if self.total_authed_packets > 1
                            || packet.payload.len() <= 16 // token + 16 byte tag
                            || !self.crypto.session.is_valid_retry(
                                // safe: Initial path is guaranteed to exist and have a remote CID
                                &self.paths.get(path_id).unwrap().rem_cid.active().expect("retry packet must have remote CID"),
                                &packet.header_data,
                                &packet.payload,
                            )
                {
                    trace!("discarding invalid Retry");
                    // - After the client has received and processed an Initial or Retry
                    //   packet from the server, it MUST discard any subsequent Retry
                    //   packets that it receives.
                    // - A client MUST discard a Retry packet with a zero-length Retry Token
                    //   field.
                    // - Clients MUST discard Retry packets that have a Retry Integrity Tag
                    //   that cannot be validated
                    return Ok(());
                }

                trace!("retrying with CID {}", rem_cid);
                let client_hello = state.client_hello.take().unwrap();
                self.handshake.retry_src_cid = Some(rem_cid);
                let path = self
                    .paths
                    .get_mut(path_id)
                    .expect("retry packet must have remote CID");
                path.rem_cid.update_initial_cid(rem_cid);
                self.handshake.rem_cid = rem_cid;

                let pns = self
                    .handshake
                    .pns_mut(Space::Initial)
                    .expect("Retry is only processed while the handshake spaces are live");
                let next_packet_number = pns.next_packet_number;
                if let Some(info) = pns.take(0) {
                    self.on_packet_acked(
                        now,
                        path_id,
                        info,
                        #[cfg(feature = "recv-ts")]
                        None,
                    );
                };

                self.discard_space(now, Space::Initial); // Make sure we clean up after any retransmitted Initials
                self.reset_initial_state(
                    rem_cid,
                    next_packet_number,
                    client_hello.len() as u64,
                    now,
                );

                let mut packet_space = PacketSpace::default();
                packet_space.pending.crypto.push_back(Crypto {
                    offset: 0,
                    data: client_hello,
                });
                self.spaces[Space::Initial] = packet_space;

                // Retransmit all 0-RTT data
                let zero_rtt =
                    mem::take(&mut self.paths.get_mut(path_id).unwrap().pns.sent_packets);
                for (_, info) in zero_rtt.into_iter() {
                    self.paths
                        .get_mut(path_id)
                        .unwrap() // safe: the path is sure to exist after `handle_packet`
                        .remove_in_flight(&info);
                    self.spaces[Space::Data].pending |= info.retransmits;
                }
                self.streams.retransmit_all_for_0rtt();

                let token_len = packet.payload.len() - 16;
                let ConnectionSide::Client { ref mut token, .. } = self.side else {
                    unreachable!("we already short-circuited if we're server");
                };
                *token = packet.payload.freeze().split_to(token_len);
                self.state = State::handshake(Handshake {
                    expected_token: Bytes::new(),
                    rem_cid_set: false,
                    client_hello: None,
                });
                Ok(())
            }
            Header::Long {
                ty: LongType::Handshake,
                dst_cid: loc_cid,
                src_cid: rem_cid,
                ..
            } => {
                if rem_cid != self.handshake.rem_cid {
                    debug!(
                        "discarding packet with mismatched remote CID: {} != {}",
                        self.handshake.rem_cid, rem_cid
                    );
                    return Ok(());
                }
                self.on_initial_path_validated();

                self.process_early_payload(now, packet)?;
                if self.state.is_closed() {
                    return Ok(());
                }

                if self.crypto.session.is_handshaking() {
                    trace!("handshake ongoing");
                    return Ok(());
                }

                if self.side.is_client() {
                    // Client-only because server params were set from the client's Initial
                    let params = self.crypto.session.transport_parameters()?.ok_or_else(|| {
                        TransportError {
                            code: TransportErrorCode::crypto(0x6d),
                            frame: MaybeFrame::None,
                            reason: "transport parameters missing".into(),
                        }
                    })?;

                    if self.has_0rtt() {
                        if !self.crypto.session.early_data_accepted().unwrap() {
                            debug_assert!(self.side.is_client());
                            debug!("0-RTT rejected");
                            self.crypto.set_accepted_0rtt(false);
                            self.streams.zero_rtt_rejected();

                            // Discard already-queued frames
                            self.spaces[Space::Data].pending = Retransmits::default();

                            // Discard 0-RTT packets
                            let sent_packets = mem::take(
                                &mut self.paths.get_mut(path_id).unwrap().pns.sent_packets,
                            );
                            for (_, packet) in sent_packets.into_iter() {
                                self.paths
                                    .get_mut(path_id)
                                    .unwrap() // safe: the path is sure to exist after `handle_packet`
                                    .remove_in_flight(&packet);
                            }
                        } else {
                            self.crypto.set_accepted_0rtt(true);
                            params.validate_resumption_from(&self.peer_params)?;
                        }
                    }
                    if let Some(token) = params.stateless_reset_token {
                        self.endpoint_events
                            .push_back(EndpointEventInner::ResetToken(
                                PathId::INITIAL,
                                self.path_data(path_id).addresses.remote,
                                token,
                            ));
                    }
                    self.handle_peer_params(params, loc_cid, rem_cid)?;
                    self.issue_first_cids(now);
                } else {
                    // Server-only
                    self.spaces[Space::Data].pending.handshake_done = true;
                    self.discard_space(now, Space::Handshake);
                }

                self.events.push_back(Event::Connected);
                self.state.move_to_established();
                trace!("established");
                self.reset_mtu_probe_timeout(now, path_id);

                // Generate CIDs for all additional paths (beyond the initial path 0)
                if let Some(neg_max_path_id) = self.negotiated_max_path_id() {
                    // Skip path ID 0 since it already has CIDs set up during handshake
                    if neg_max_path_id.0 > 0 {
                        self.issue_first_path_cids(now, PathId(1), neg_max_path_id);
                    }
                }
                Ok(())
            }
            Header::Initial(InitialHeader {
                dst_cid: loc_cid,
                src_cid: rem_cid,
                ..
            }) => {
                if !state.rem_cid_set {
                    trace!("switching remote CID to {}", rem_cid);
                    let mut state = state.clone();
                    self.paths
                        .get_mut(path_id)
                        .expect("Initial packet must have remote CID")
                        .rem_cid
                        .update_initial_cid(rem_cid);
                    self.handshake.new_rem_cid(rem_cid);
                    state.rem_cid_set = true;
                    self.state = State::handshake(state);
                } else if rem_cid != self.handshake.rem_cid {
                    debug!(
                        "discarding packet with mismatched remote CID: {} != {}",
                        self.handshake.rem_cid, rem_cid
                    );
                    return Ok(());
                }

                let starting_space = self.highest_space;
                self.process_early_payload(now, packet)?;

                if self.side.is_server()
                    && starting_space == Space::Initial
                    && self.highest_space != Space::Initial
                {
                    let params = self.crypto.session.transport_parameters()?.ok_or_else(|| {
                        TransportError {
                            code: TransportErrorCode::crypto(0x6d),
                            frame: MaybeFrame::None,
                            reason: "transport parameters missing".into(),
                        }
                    })?;
                    self.handle_peer_params(params, loc_cid, rem_cid)?;
                    self.issue_first_cids(now);
                    self.init_0rtt();
                }
                Ok(())
            }
            Header::Long {
                ty: LongType::ZeroRtt,
                ..
            } => {
                self.process_payload(now, addresses, path_id, number.unwrap(), packet)?;
                Ok(())
            }
            Header::VersionNegotiate { .. } => {
                if self.total_authed_packets > 1 {
                    return Ok(());
                }
                let supported = packet
                    .payload
                    .chunks(4)
                    .any(|x| match <[u8; 4]>::try_from(x) {
                        Ok(version) => self.version == u32::from_be_bytes(version),
                        Err(_) => false,
                    });
                if supported {
                    return Ok(());
                }
                debug!("remote doesn't support our version");
                Err(ConnectionError::VersionMismatch)
            }
            Header::Short { .. } => unreachable!(
                "short packets received during handshake are discarded in handle_packet"
            ),
        }
    }

    /// Process an Initial or Handshake packet payload
    fn process_early_payload(
        &mut self,
        now: Instant,
        packet: Packet,
    ) -> Result<(), TransportError> {
        debug_assert_ne!(packet.header.space(), Space::Data);
        let payload_len = packet.payload.len();
        let mut ack_eliciting = false;
        for result in frame::Iter::new(
            packet.payload.freeze(),
            #[cfg(feature = "recv-ts")]
            false,
        )? {
            let frame = result?;
            let span = match frame {
                Frame::Padding => continue,
                _ => Some(trace_span!("frame", ty = %frame.ty())),
            };

            self.paths
                .get_mut(PathId::INITIAL)
                .map(|p| p.stats.frame_rx.record(frame.ty()));

            let _guard = span.as_ref().map(|x| x.enter());
            ack_eliciting |= frame.is_ack_eliciting();

            if frame.is_multipath() {
                return Err(TransportError::PROTOCOL_VIOLATION(
                    "Multipath-specific frames MUST only be sent in 1-RTT packets",
                ));
            }

            // Process frames
            match frame {
                Frame::Padding | Frame::Ping => {}
                Frame::Crypto(frame) => {
                    self.read_crypto(packet.header.space(), &frame, payload_len)?;
                }
                Frame::Ack(ack) => {
                    self.on_ack_received(
                        now,
                        SpaceId::new(packet.header.space(), PathId::INITIAL),
                        ack,
                    )?;
                }
                Frame::Close(reason) => {
                    self.draining(now, Some(reason.into()));
                    return Ok(());
                }
                _ => {
                    let mut err =
                        TransportError::PROTOCOL_VIOLATION("illegal frame type in handshake");
                    err.frame = MaybeFrame::Known(frame.ty());
                    return Err(err);
                }
            }
        }

        if ack_eliciting {
            // In the initial and handshake spaces, ACKs must be sent immediately
            if let Some(pns) = self.handshake.pns_mut(packet.header.space()) {
                pns.pending_acks.set_immediate_ack_required();
            }
        }

        self.write_crypto();
        Ok(())
    }

    #[hotpath::measure]
    fn process_payload(
        &mut self,
        now: Instant,
        addresses: FourTuple,
        path_id: PathId,
        number: u64,
        packet: Packet,
    ) -> Result<(), TransportError> {
        let payload = packet.payload.freeze();
        let mut is_non_probing = false;
        let mut ack_eliciting = false;
        let mut close = None;
        let payload_len = payload.len();

        let stats = &mut self
            .paths
            .get_mut(path_id)
            .ok_or_else(|| TransportError::PROTOCOL_VIOLATION("packet received on unknown path"))?
            .stats;
        stats.received_packets += 1;
        stats.received_bytes += payload_len as u64;

        #[cfg(feature = "recv-ts")]
        let ack_has_timestamps =
            self.peer_params.max_receive_timestamps_per_ack.is_some() && packet.header.is_1rtt();

        let local = addresses.local;
        let remote = addresses.remote;
        for result in frame::Iter::new(
            payload,
            #[cfg(feature = "recv-ts")]
            ack_has_timestamps,
        )? {
            let frame = result?;
            let span = match frame {
                Frame::Padding => continue,
                _ => Some(trace_span!("frame", ty = %frame.ty())),
            };

            self.paths
                .get_mut(path_id)
                .map(|p| p.stats.frame_rx.record(frame.ty()));
            // Crypto, Stream and Datagram frames are special cased in order no pollute
            // the log with payload data
            match &frame {
                Frame::Crypto(f) => {
                    trace!(offset = f.offset, len = f.data.len(), "got crypto frame");
                }
                Frame::Stream(f) => {
                    trace!(id = %f.id, offset = f.offset, len = f.data.len(), fin = f.fin, "got stream frame");
                }
                Frame::Datagram(f) => {
                    trace!(len = f.data.len(), "got datagram frame");
                }
                f => {
                    trace!("got frame {:?}", f);
                }
            }

            let _guard = span.as_ref().map(|x| x.enter());
            if packet.header.is_0rtt() {
                match frame {
                    Frame::Crypto(_) | Frame::Close(Close::Application(_)) => {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "illegal frame type in 0-RTT",
                        ));
                    }
                    _ => {}
                }
            }
            ack_eliciting |= frame.is_ack_eliciting();

            // Check whether this could be a probing packet and multipath frame
            is_non_probing |= !frame.is_probing();
            let is_multipath_frame = frame.is_multipath();

            if is_multipath_frame && packet.header.is_0rtt() {
                return Err(TransportError::PROTOCOL_VIOLATION(
                    "Multipath-specific frames MUST only be sent in 1-RTT packets",
                ));
            } else if is_multipath_frame && !self.multipath_enabled() {
                return Err(TransportError::PROTOCOL_VIOLATION(
                    "Multipath-specific frames received but multipath is not enabled",
                ));
            }

            match frame {
                Frame::Crypto(frame) => {
                    self.read_crypto(Space::Data, &frame, payload_len)?;
                }
                Frame::Stream(frame) => {
                    let Some(_path) = self.paths.get(path_id) else {
                        debug!(%path_id, "discarding STREAM frame for unknown path");
                        continue;
                    };
                    if self.streams.received(frame, payload_len)?.should_transmit() {
                        self.spaces[Space::Data].pending.max_data = true;
                    }
                }
                Frame::Ack(ack) => {
                    self.on_ack_received(now, SpaceId::Data(ack.path_id.unwrap_or_default()), ack)?;
                }
                Frame::Padding | Frame::Ping => {}
                Frame::Close(reason) => {
                    close = Some(reason);
                }
                Frame::PathChallenge(challenge) => {
                    let (local, needs_probe) = if let Some(path) = self.paths.get_mut(path_id) {
                        let data = match path.data.active_mut() {
                            Some(data) => data,
                            None => {
                                debug!(%path_id, "discarding PATH_CHALLENGE for inactive path");
                                continue;
                            }
                        };
                        let local = data.addresses.local;
                        data.path_responses.push(number, challenge.0, remote);
                        let needs_probe = remote == data.addresses.remote && data.is_validated();

                        path.pns.pending_acks.set_immediate_ack_required();
                        (local, needs_probe)
                    } else {
                        debug!(%path_id, "discarding PATH_CHALLENGE for unknown path");
                        continue;
                    };

                    if needs_probe {
                        // PATH_CHALLENGE on active path, possible off-path packet forwarding
                        // attack. Send a non-probing packet to recover the active path.
                        match self.peer_supports_ack_frequency() {
                            true => self.immediate_ack(path_id),
                            false => self.ping_on_path(path_id),
                        }
                    }

                    if self.side.is_server() {
                        debug!(?path_id, "New path opened");
                        self.events.push_back(Event::Path(PathEvent::Opened {
                            id: path_id,
                            addr: local,
                        }));
                    }
                }
                Frame::PathResponse(response) => {
                    // Should always be `Some` as we ensured the path exists at `handle_packet`
                    let mut validated = false;
                    if let Some(path) = self.paths.get_mut(path_id) {
                        let data = match path.data.active_mut() {
                            Some(data) => data,
                            None => {
                                debug!(%path_id, "discarding PATH_RESPONSE for inactive path");
                                continue;
                            }
                        };
                        if data.challenge == Some(response.0) && remote == data.addresses.remote {
                            trace!("new path validated");
                            self.timers.stop((path_id, BaseTimer::PathValidation));
                            data.challenge = None;
                            validated = data.validate();
                            if let Some((_, ref mut prev_path)) = path.prev {
                                prev_path.challenge = None;
                                prev_path.challenge_pending = false;
                            } else {
                                self.events
                                    .push_back(Event::Path(PathEvent::Validated { id: path_id }));
                                if let Some(scheduler) = self.packet_scheduler.as_mut() {
                                    scheduler.on_path_validated(path_id);
                                }
                            }
                            path.pns.pending_acks.set_immediate_ack_required();
                        } else {
                            warn!(
                                %response,
                                "ignoring invalid PATH_RESPONSE for path {}", path_id
                            );
                        }
                    }
                    if validated {
                        self.steering.on_path_usable_changed(path_id, true);
                        self.reset_mtu_probe_timeout(now, path_id);
                    }
                }
                Frame::MaxData(frame::MaxData(bytes)) => {
                    self.streams.received_max_data(bytes);
                }
                Frame::MaxStreamData(frame::MaxStreamData { id, offset }) => {
                    self.streams.received_max_stream_data(id, offset)?;
                }
                Frame::MaxStreams(frame::MaxStreams { dir, count }) => {
                    self.streams.received_max_streams(dir, count)?;
                }
                Frame::ResetStream(frame) => {
                    if self.streams.received_reset(frame)?.should_transmit() {
                        self.spaces[Space::Data].pending.max_data = true;
                    }
                }
                Frame::DataBlocked(frame::DataBlocked(offset)) => {
                    debug!(offset, "peer claims to be blocked at connection level");
                }
                Frame::StreamDataBlocked(frame::StreamDataBlocked { id, offset }) => {
                    if id.initiator() == self.side.side() && id.dir() == Dir::Uni {
                        debug!("got STREAM_DATA_BLOCKED on send-only {}", id);
                        return Err(TransportError::STREAM_STATE_ERROR(
                            "STREAM_DATA_BLOCKED on send-only stream",
                        ));
                    }
                    debug!(
                        stream = %id,
                        offset, "peer claims to be blocked at stream level"
                    );
                }
                Frame::StreamsBlocked(frame::StreamsBlocked { dir, limit }) => {
                    if limit > MAX_STREAM_COUNT {
                        return Err(TransportError::FRAME_ENCODING_ERROR(
                            "unrepresentable stream limit",
                        ));
                    }
                    debug!(
                        "peer claims to be blocked opening more than {} {} streams",
                        limit, dir
                    );
                }
                Frame::StopSending(frame::StopSending { id, error_code }) => {
                    if id.initiator() != self.side.side() {
                        if id.dir() == Dir::Uni {
                            debug!("got STOP_SENDING on recv-only {}", id);
                            return Err(TransportError::STREAM_STATE_ERROR(
                                "STOP_SENDING on recv-only stream",
                            ));
                        }
                    } else if self.streams.is_local_unopened(id) {
                        return Err(TransportError::STREAM_STATE_ERROR(
                            "STOP_SENDING on unopened stream",
                        ));
                    }
                    self.streams.received_stop_sending(id, error_code);
                }
                Frame::RetireConnectionId(ret_cid) => {
                    let path_id = ret_cid.path_id.unwrap_or_default();
                    if path_id > self.local_max_path_id {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "(PATH_)RETIRE_CONNECTION_ID with path ID larger than announced max path ID",
                        ));
                    }
                    let sequence = ret_cid.sequence;
                    let allow_more_cids = self
                        .paths
                        .get_mut(path_id)
                        .ok_or_else(|| {
                            TransportError::PROTOCOL_VIOLATION(
                                "(PATH_)RETIRE_CONNECTION_ID received but no path CID state found",
                            )
                        })?
                        .local_cid
                        .on_cid_retirement(sequence, self.peer_params.issue_cids_limit())?;
                    self.endpoint_events
                        .push_back(EndpointEventInner::RetireConnectionId(
                            now,
                            path_id,
                            sequence,
                            allow_more_cids,
                        ));
                }
                Frame::NewConnectionId(new_cid) => {
                    // If multipath is enabled but still receiving `NEW_CONNECTION_ID` frames,
                    // we automatically map them to the initial path.
                    let path_id = new_cid.path_id.unwrap_or_default();
                    trace!(
                        path_id = %path_id,
                        sequence = new_cid.sequence,
                        id = %new_cid.id,
                        retire_prior_to = new_cid.retire_prior_to,
                    );
                    if path_id > self.local_max_path_id {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "PATH_NEW_CONNECTION_ID with path ID larger than announced max path ID",
                        ));
                    }

                    if !self.paths.contains_key(path_id) {
                        // If this is a new path ID, we need to set up its state. However, if the path ID is
                        // from an abandoned path, we simply ignore the frame as described in the draft:
                        // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-15#section-4-3
                        if self.abandoned_paths.contains(&path_id) {
                            continue;
                        }
                        let (cid_len, cid_lifetime) =
                            self.cid_config().expect("at least one path must exist");
                        let cid_state = CidState::new(cid_len, cid_lifetime, now, 0);
                        self.paths.insert(
                            path_id,
                            PathState::new(
                                cid_state,
                                CidQueue::default(),
                                PacketNumberSpace::new(now, Space::Data, &mut self.rng),
                                None,
                            ),
                        );
                    }

                    let path = self.paths.get_mut(path_id).unwrap(); // safe: checked existence above
                    let is_new_path = path.rem_cid.is_empty();

                    if is_new_path && path_id != PathId::INITIAL {
                        self.events
                            .push_back(Event::Path(PathEvent::Issued { id: path_id }));
                    }

                    if new_cid.id.is_empty() {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "(PATH_)NEW_CONNECTION_ID when CIDs aren't in use",
                        ));
                    }
                    if new_cid.retire_prior_to > new_cid.sequence {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "(PATH_)NEW_CONNECTION_ID retiring unissued CIDs",
                        ));
                    }

                    use crate::cid_queue::InsertError;
                    match path.rem_cid.insert(new_cid) {
                        Ok(None) => {}
                        Ok(Some((None, reset_token))) => {
                            // No CIDs were retired, but we still got a reset token.
                            self.set_reset_token(path_id, reset_token, remote);
                        }
                        Ok(Some((Some(retired), reset_token))) => {
                            let pending_retired = &mut self.spaces[Space::Data].pending.retire_cids;
                            /// Ensure `pending_retired` cannot grow without bound. Limit is
                            /// somewhat arbitrary but very permissive.
                            const MAX_PENDING_RETIRED_CIDS: u64 = CidQueue::LEN as u64 * 10;
                            // We don't bother counting in-flight frames because those are bounded
                            // by congestion control.
                            if (pending_retired.len() as u64)
                                .saturating_add(retired.end.saturating_sub(retired.start))
                                > MAX_PENDING_RETIRED_CIDS
                            {
                                return Err(TransportError::CONNECTION_ID_LIMIT_ERROR(
                                    "queued too many retired CIDs",
                                ));
                            }
                            pending_retired.extend(retired.map(|seq| (path_id, seq)));
                            self.set_reset_token(path_id, reset_token, remote);
                        }
                        Err(InsertError::ExceedsLimit) => {
                            tracing::warn!("peer exceeded connection ID limit on path {}", path_id);
                            return Err(TransportError::CONNECTION_ID_LIMIT_ERROR(""));
                        }
                        Err(InsertError::Retired) => {
                            trace!("discarding already-retired");
                            // RETIRE_CONNECTION_ID might not have been previously sent if e.g. a
                            // range of connection IDs larger than the active connection ID limit
                            // was retired all at once via retire_prior_to.
                            self.spaces[Space::Data]
                                .pending
                                .retire_cids
                                .push((path_id, new_cid.sequence));
                            continue;
                        }
                    };

                    if self.side.is_server()
                        && path_id == PathId::INITIAL
                        && self.paths.get(path_id).unwrap().rem_cid.active_seq() == 0
                    {
                        // We're a server still using the initial remote CID for the client, so
                        // let's switch immediately to enable clientside stateless resets.
                        self.update_rem_cid(path_id);
                    }
                }
                Frame::NewToken(frame::NewToken { token }) => {
                    let ConnectionSide::Client {
                        token_store,
                        server_name,
                        ..
                    } = &self.side
                    else {
                        return Err(TransportError::PROTOCOL_VIOLATION("client sent NEW_TOKEN"));
                    };
                    if token.is_empty() {
                        return Err(TransportError::FRAME_ENCODING_ERROR("empty token"));
                    }
                    trace!("got new token");
                    token_store.insert(server_name, token);
                }
                Frame::Datagram(datagram) => {
                    if self
                        .datagrams
                        .received(datagram, &self.config.datagram_receive_buffer_size)?
                    {
                        self.events.push_back(Event::DatagramReceived);
                    }
                }
                Frame::AckFrequency(ack_frequency) => {
                    // This frame can only be sent in the Data space
                    let path =
                        self.paths
                            .get_mut(path_id)
                            .ok_or(TransportError::PROTOCOL_VIOLATION(
                                "AckFrequency frame received on unknown path",
                            ))?;

                    if !self
                        .ack_frequency
                        .ack_frequency_received(&ack_frequency, &mut path.pns.pending_acks)?
                    {
                        // The AckFrequency frame is stale (we have already received a more recent one)
                        continue;
                    }

                    for (path_id, path) in self.paths.iter_mut() {
                        // Our `max_ack_delay` has been updated, so we may need to adjust its associated
                        // timeout
                        if let Some(timeout) = path
                            .pns
                            .pending_acks
                            .max_ack_delay_timeout(self.ack_frequency.max_ack_delay)
                        {
                            self.timers.set((path_id, BaseTimer::MaxAckDelay), timeout);
                        }
                    }
                }
                Frame::ImmediateAck => {
                    // This frame can only be sent in the Data space
                    if let Some(path) = self.paths.get_mut(path_id) {
                        path.pns.pending_acks.set_immediate_ack_required();
                    }
                }
                Frame::HandshakeDone => {
                    if self.side.is_server() {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "client sent HANDSHAKE_DONE",
                        ));
                    }
                    if self.crypto.has_keys(EncryptionLevel::Handshake) {
                        self.discard_space(now, Space::Handshake);
                    }
                }
                Frame::PathAbandon(reason) => {
                    let id = reason.path_id;
                    let error_code = reason.error_code;
                    if id > self.local_max_path_id {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "PATH_ABANDON with path ID larger than announced max path ID",
                        ));
                    }
                    match self.close_path_inner(now, id, error_code) {
                        Ok(()) => {
                            trace!(?id, "path abandoned by peer");
                            self.events
                                .push_back(Event::Path(PathEvent::Closed { id, error_code }));
                        }
                        Err(ClosePathError::AlreadyClosed) => {
                            trace!(?id, "path abandon confirmed by peer");
                            self.events
                                .push_back(Event::Path(PathEvent::Closed { id, error_code }));
                        }
                        Err(ClosePathError::LastPath) => {
                            trace!("cannot abandon last remaining path, closing connection");
                            let reason = ConnectionClose {
                                error_code: TransportErrorCode::PROTOCOL_VIOLATION,
                                frame_type: MaybeFrame::Known(FrameType::PathAbandon),
                                reason: Bytes::from_static(b"cannot abandon last remaining path"),
                            };
                            self.close_inner(now, reason, false);
                        }
                    }
                    self.timers.set(
                        (id, BaseTimer::Abandon),
                        now + 3 * self.pto_max_path(Space::Data),
                    );
                    self.timers.stop((id, BaseTimer::AbandonConfirm));
                }
                Frame::PathStatus(status) => {
                    let status_type = status.to_type();
                    let status_inner = match status {
                        PathStatus::Available(s) | PathStatus::Backup(s) => s,
                    };
                    let path_id = status_inner.path_id;
                    if path_id > self.local_max_path_id {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "PATH_STATUS with path ID larger than announced max path ID",
                        ));
                    }
                    let path_data = match self.path_mut(path_id) {
                        Some(path) => path,
                        None => {
                            if self.abandoned_paths.contains(&path_id) {
                                // The path is already abandoned, so we ignore the status update.
                                continue;
                            }
                            return Err(TransportError::PROTOCOL_VIOLATION(
                                "PATH_STATUS for unknown path ID",
                            ));
                        }
                    };
                    if path_data
                        .path_status
                        .set_remote_status(status_inner.path_status_sequence, status_type)
                        .is_err()
                    {
                        // Ignore frames with invalid sequence numbers
                        continue;
                    }
                    self.events.push_back(Event::Path(PathEvent::RemoteStatus {
                        id: path_id,
                        status: status_type,
                    }));
                }
                Frame::MaxPathId(frame::MaxPathId(max_path_id)) => {
                    // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-21#section-4.6
                    // "MUST NOT be lower than the value advertised in the initial_max_path_id transport parameter"
                    let initial_max_path_id = self
                        .peer_params
                        .initial_max_path_id
                        .expect("multipath enabled implies peer advertised initial_max_path_id");
                    if max_path_id < initial_max_path_id {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "MAX_PATH_ID lower than initial_max_path_id transport parameter",
                        ));
                    }
                    // Ignore non-increasing frames
                    let old_max = self.rem_max_path_id;
                    if max_path_id > old_max {
                        let from = old_max
                            .next()
                            .expect("max_path_id > old_max implies old_max < u32::MAX");
                        self.rem_max_path_id = max_path_id;
                        self.issue_first_path_cids(
                            now,
                            from,
                            self.negotiated_max_path_id().unwrap(), // safe: multipath is enabled
                        );
                    }
                }
                Frame::PathsBlocked(frame::PathsBlocked(max_path_id)) => {
                    if max_path_id > self.local_max_path_id {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "PATHS_BLOCKED with path ID larger than announced max path ID",
                        ));
                    }
                    // Let the user application decide what to do
                    self.events.push_back(Event::Path(PathEvent::Blocked {
                        max_path_id: max_path_id,
                    }));
                }
                Frame::PathCidsBlocked(frame::PathCidsBlocked {
                    path_id,
                    next_sequence,
                }) => {
                    if path_id > self.local_max_path_id {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "PATH_CIDS_BLOCKED with path ID larger than announced max path ID",
                        ));
                    }
                    // According to RFC: next sequence number cannot be larger than the current one.
                    // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-15#section-4.7-13
                    // What if it is lower than the current next sequence? RFC does not specify.
                    // For now, we just ignore it.
                    let cur_next_seq = self
                        .paths
                        .get(path_id)
                        .map_or(0, |state| state.local_cid.max_active_seq() + 1);
                    if next_sequence > cur_next_seq {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "PATH_CIDS_BLOCKED with next_sequence higher than local next sequence",
                        ));
                    }
                    // Peer lacks CIDs for the path, to avoid amplification attacks we ensure by either
                    // issuing the first CIDs if it doesn't have any or by requesting the remaining ones.
                    if next_sequence == 0 {
                        self.issue_first_path_cids(now, path_id, path_id);
                    } else if !self.paths.contains_key(path_id) || next_sequence < cur_next_seq {
                        // next_seq is not 0 and we never sent CIDs for this path or it is
                        // lower than current value, this is an error, we ignore the frame
                        continue;
                    } else {
                        // If the peer has at least one space for a new CID, we request the next CID.
                        // If he does not and did not retire CIDs before sending this frame, we ignore it.
                        let n = self
                            .paths
                            .get(path_id)
                            .unwrap() // safe here because we know for sure it exists
                            .local_cid
                            .space(self.peer_params.issue_cids_limit());
                        if n > 0 {
                            self.endpoint_events
                                .push_back(EndpointEventInner::NeedIdentifiers(now, path_id, n));
                        }
                    }
                }
            }
        }

        let pns = &mut self.paths.get_mut(path_id).unwrap().pns;
        if pns
            .pending_acks
            .packet_received(now, number, ack_eliciting, &pns.dedup)
        {
            if self.abandoned_paths.contains(&path_id) {
                pns.pending_acks.set_immediate_ack_required();
            } else {
                self.timers.set(
                    (path_id, BaseTimer::MaxAckDelay),
                    now + self.ack_frequency.max_ack_delay,
                );
            }
        }

        // Issue stream ID credit due to ACKs of outgoing finish/resets and incoming finish/resets
        // on stopped streams. Incoming finishes/resets on open streams are not handled here as they
        // are only freed, and hence only issue credit, once the application has been notified
        // during a read on the stream.
        let pending = &mut self.spaces[Space::Data].pending;
        self.streams.queue_max_stream_id(pending);

        if let Some(reason) = close {
            self.draining(now, Some(reason.into()));
            // RFC 9000 §10.2-3: an endpoint that receives a CONNECTION_CLOSE
            // MAY send a single CONNECTION_CLOSE in response before entering
            // the draining state. We opt into this optimization here so the
            // peer can stop retransmitting its CLOSE immediately. Draining
            // itself remains silent (see `draining()`); this is a one-shot
            // acknowledgment, not a retransmission loop.
            self.close = true;
        }

        let path = self.paths.get_mut(path_id).unwrap();
        let addresses = path.data.active().unwrap().addresses;
        let is_largest_received_pn = Some(number) == path.pns.largest_rx_packet;
        if remote != addresses.remote && is_non_probing && is_largest_received_pn {
            let ConnectionSide::Server { ref server_config } = self.side else {
                panic!("packets from unknown remote should be dropped by clients");
            };
            debug_assert!(
                server_config.migration,
                "migration-initiating packets should have been dropped immediately"
            );
            self.migrate(now, remote, path_id);
            // Break linkability, if possible
            self.update_rem_cid(path_id);
            self.spin = false;
        } else if local != addresses.local
            && is_non_probing
            && is_largest_received_pn
            && self.side.is_client()
        {
            self.events.push_back(Event::Path(PathEvent::Migrated {
                prev_addr: addresses.local,
                addr: local,
            }));
            self.path_data_mut(path_id).addresses.local = local;
        }

        Ok(())
    }

    /// Switch to a new path in response to a migration-initiating packet
    ///
    /// Called when an authenticated packet arrives from an unexpected peer address. A
    /// fresh path is installed for `remote` and a `PATH_CHALLENGE` is armed so the new
    /// address must be confirmed before it is fully trusted. If `remote` looks like a
    /// NAT rebinding of the existing peer, RTT and congestion state are carried over
    /// instead of being reset.
    ///
    /// The old path is retained as a fallback only if it was already validated;
    /// otherwise it is dropped to avoid invalidating a `PATH_RESPONSE` the peer may
    /// already have in flight for it.
    ///
    /// # Panics
    ///
    /// Panics if `path_id` does not refer to an active path with an active remote CID.
    /// The caller must ensure the packet triggering migration is properly authenticated
    /// and associated with a valid path.
    fn migrate(&mut self, now: Instant, remote: SocketAddr, path_id: PathId) {
        trace!(%remote, "migration initiated");
        // Reset rtt/congestion state for new path unless it looks like a NAT rebinding.
        // Note that the congestion window will not grow until validation terminates. Helps mitigate
        // amplification attacks performed by spoofing source addresses.
        let prev_pto = self.pto(SpaceId::Data(path_id));
        let path = self
            .paths
            .get_mut(path_id)
            .expect("migration on unknown path");
        let generation = path.new_migration();
        let data = path.data.active_mut().expect("migration on pending path");
        let local = data.addresses.local;
        let mut new_path = if remote.is_ipv4() && remote.ip() == data.addresses.remote.ip() {
            PathData::from_previous(remote, data, generation, now)
        } else {
            let peer_max_udp_payload_size =
                u16::try_from(self.peer_params.max_udp_payload_size.into_inner())
                    .unwrap_or(u16::MAX);
            PathData::new(
                FourTuple { remote, local },
                self.allow_mtud,
                Some(peer_max_udp_payload_size),
                generation,
                now,
                data.config.clone(),
                path_id,
            )
        };
        #[cfg(feature = "recv-ts")]
        if new_path.ack_timestamp_builder.is_none() {
            new_path.ack_timestamp_builder = data.ack_timestamp_builder.clone();
        }
        new_path.challenge = Some(self.rng.random());
        new_path.challenge_pending = true;

        let mut prev = mem::replace(data, new_path);
        // Don't clobber the original path if the previous one hasn't been validated yet
        if prev.challenge.is_none() {
            prev.challenge = Some(self.rng.random());
            prev.challenge_pending = true;
            let rem_cid = path
                .rem_cid
                .active()
                .expect("migrating path must have an active remote CID");
            self.paths.get_mut(path_id).unwrap().prev = Some((rem_cid, prev));
        }

        self.timers.set(
            (path_id, BaseTimer::PathValidation),
            now + 3 * cmp::max(self.pto(SpaceId::Data(path_id)), prev_pto),
        );
    }

    /// Handle a change in the local address, i.e. an active migration
    pub fn local_address_changed(&mut self, path_id: PathId) {
        self.update_rem_cid(path_id);
        self.ping_on_path(path_id);
    }

    /// Switch to a previously unused remote connection ID, if possible
    fn update_rem_cid(&mut self, path_id: PathId) {
        let Some(path) = self.paths.get_mut(path_id) else {
            return;
        };
        if !path.is_active() {
            return;
        }
        let (reset_token, retired) = match path.rem_cid.next() {
            Some(x) => x,
            None => return,
        };

        // Retire the current remote CID and any CIDs we had to skip.
        self.spaces[Space::Data]
            .pending
            .retire_cids
            .extend(retired.map(|seq| (path_id, seq)));
        // safe: always sure it's Active if here
        let remote = path.data.active().unwrap().addresses.remote;
        self.set_reset_token(path_id, reset_token, remote);
    }

    /// Sets the stateless reset token for a path
    ///
    /// Associates a cryptographically secure reset token with a path, enabling stateless
    /// connection reset detection on a per-path basis. The token is linked to the path's
    /// currently active CID. Since each path uses only one active CID at a time, only one
    /// reset token per path is needed.
    ///
    /// The token is stored locally and registered with the endpoint for stateless reset
    /// detection.
    ///
    /// If the `remote` address is `None`, the path's current remote address is used. This
    /// means the path must already exist in the connection's path map. If not a panic will
    /// occur.
    fn set_reset_token(&mut self, path_id: PathId, reset_token: ResetToken, remote: SocketAddr) {
        self.endpoint_events
            .push_back(EndpointEventInner::ResetToken(path_id, remote, reset_token));

        if let Some(path) = self.paths.get_mut(path_id) {
            path.new_token(reset_token);
        }
    }

    /// Issue an initial set of connection IDs to the peer upon connection
    fn issue_first_cids(&mut self, now: Instant) {
        if let Some(cid_state) = self.paths.get(PathId::INITIAL).map(|p| &p.local_cid) {
            if cid_state.cid_len() == 0 {
                return;
            }

            // Subtract 1 to account for the CID we supplied while handshaking
            let mut n = self.peer_params.issue_cids_limit() - 1;
            if let ConnectionSide::Server { server_config } = &self.side {
                if server_config.has_preferred_address() {
                    // We also sent a CID in the transport parameters
                    n -= 1;
                }
            }
            self.endpoint_events
                .push_back(EndpointEventInner::NeedIdentifiers(now, PathId::INITIAL, n));
        }
    }

    fn issue_first_path_cids(&mut self, now: Instant, from_path_id: PathId, to_path_id: PathId) {
        // Get cid_len and cid_lifetime from an existing CidState. Always one path must exist at
        // this point, so we can safely unwrap.
        let (cid_len, cid_lifetime) = self
            .cid_config()
            .expect("at least one path must exist to issue CIDs for new paths");

        // Only iterate through the new path IDs that need CIDs
        for path_id_value in from_path_id.0..=to_path_id.0 {
            let path_id = PathId(path_id_value);

            // Skip if this path already has issued CIDs
            if let Some(path) = self.paths.get(path_id) {
                if path.local_cid.issued() > 0 {
                    continue;
                }
            } else {
                let cid_state = CidState::new(
                    cid_len,
                    cid_lifetime,
                    now,
                    0, // No CIDs issued yet for this new path
                );

                self.paths.insert(
                    path_id,
                    PathState::new(
                        cid_state,
                        CidQueue::default(),
                        PacketNumberSpace::new(now, Space::Data, &mut self.rng),
                        None,
                    ),
                );
            }

            // Request CIDs for this new path up to the active connection ID limit (same for all paths)
            self.endpoint_events
                .push_back(EndpointEventInner::NeedIdentifiers(
                    now,
                    path_id,
                    self.peer_params.issue_cids_limit(),
                ));
        }
    }

    fn close_common(&mut self) {
        trace!("connection closed");
        self.timers.clear();
    }

    fn set_close_timer(&mut self, now: Instant) {
        self.timers.set(
            Timer::Conn(ConnTimer::Close),
            now + 3 * self.pto_max_path(self.highest_space),
        );
    }

    /// Handle transport parameters received from the peer
    fn handle_peer_params(
        &mut self,
        params: TransportParameters,
        loc_cid: ConnectionId,
        rem_cid: ConnectionId,
    ) -> Result<(), TransportError> {
        if params.initial_max_path_id.is_some() && (loc_cid.is_empty() || rem_cid.is_empty()) {
            return Err(TransportError::PROTOCOL_VIOLATION(
                "Zero-length CIDs use is forbidden for multipath",
            ));
        }
        if Some(self.handshake.orig_rem_cid) != params.initial_src_cid
            || (self.side.is_client()
                && (Some(self.handshake.initial_dst_cid) != params.original_dst_cid
                    || self.handshake.retry_src_cid != params.retry_src_cid))
        {
            return Err(TransportError::TRANSPORT_PARAMETER_ERROR(
                "CID authentication failure",
            ));
        }

        self.set_peer_params(params);

        if self.multipath_negotiated() {
            self.packet_scheduler = self
                .config
                .packet_scheduler
                .as_ref()
                .map(|factory| factory.clone().build());

            if let Some(scheduler) = self.packet_scheduler.as_mut() {
                for id in self
                    .paths
                    .iter()
                    .filter_map(|(id, p)| p.data.active().filter(|d| d.is_validated()).map(|_| id))
                {
                    scheduler.on_path_validated(id);
                }
            }
        }

        Ok(())
    }

    fn set_peer_params(&mut self, params: TransportParameters) {
        self.streams.set_params(&params);
        self.idle_timeout =
            negotiate_max_idle_timeout(self.config.max_idle_timeout, Some(params.max_idle_timeout));
        trace!("negotiated max idle timeout {:?}", self.idle_timeout);
        let path_id = PathId::INITIAL;
        if let Some(ref info) = params.preferred_address {
            self.paths.get_mut(path_id).expect("no initial path to set params").rem_cid.insert(frame::NewConnectionId {
                path_id: Some(path_id), // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-15#section-2.2-3
                sequence: 1,
                id: info.connection_id,
                reset_token: info.stateless_reset_token,
                retire_prior_to: 0,
            }).expect("preferred address CID is the first received, and hence is guaranteed to be legal");
        }
        self.ack_frequency.peer_max_ack_delay = get_max_ack_delay(&params);

        #[cfg(feature = "recv-ts")]
        if params.max_receive_timestamps_per_ack.is_some() {
            self.path_data_mut(path_id)
                .ack_timestamp_builder
                .get_or_insert_with(|| {
                    // TODO: This should come from `TransportConfig` if that gets configurable.
                    let shift = TransportParameters::default()
                        .receive_timestamps_exponent
                        .into_inner();
                    let max_per_ack = params.max_receive_timestamps_per_ack.unwrap().into_inner();
                    ack_recv_timestamp::AckTimestampBuilder::new(shift, max_per_ack)
                });
        }

        if let (Some(local_max_path_id), Some(peer_max_path_id)) =
            (self.config.max_additional_paths, params.initial_max_path_id)
        {
            self.local_max_path_id = local_max_path_id;
            self.rem_max_path_id = peer_max_path_id;
            trace!(local_max_path_id = %self.local_max_path_id, rem_max_path_id = %self.rem_max_path_id, "negotiated multipath parameters");

            self.paths.promote(self.local_max_path_id);
        }

        if let Some(token) = params.stateless_reset_token {
            self.paths.get_mut(path_id).unwrap().new_token(token);
        }

        self.peer_params = params;
        let peer_params_max_udp_payload_size = self.peer_params.max_udp_payload_size;
        self.path_data_mut(path_id)
            .mtud
            .on_peer_max_udp_payload_size_received(
                u16::try_from(peer_params_max_udp_payload_size.into_inner()).unwrap_or(u16::MAX),
            );
    }

    fn decrypt_packet(
        &mut self,
        now: Instant,
        path_id: PathId,
        packet: &mut Packet,
    ) -> Result<Option<u64>, Option<TransportError>> {
        // Reject before constructing the SpaceId
        if path_id != PathId::INITIAL && packet.header.space() != Space::Data {
            return Err(Some(TransportError::PROTOCOL_VIOLATION(
                "Non-data packets must be sent on the initial path",
            )));
        }
        // Packets that do not belong to known path ids are valid as long as they can be decrypted. In
        // this case we assume the initial packet number
        let rx_packet = self
            .pns(SpaceId::new(packet.header.space(), path_id))
            .and_then(|pns| pns.largest_rx_packet);
        let result = self.crypto.decrypt_packet_body(
            packet,
            (self.multipath_enabled() && packet.header.space() == Space::Data).then_some(path_id),
            rx_packet,
        )?;

        let result = match result {
            Some(r) => r,
            None => return Ok(None),
        };

        if result.new_phase
            && self
                .crypto
                .record_phase_boundary(path_id, result.number, now)
        {
            self.set_key_discard_timer(now, packet.header.space());
        }

        if result.incoming_key_update {
            trace!("key update authenticated");
            self.crypto
                .update_keys(Some((path_id, result.number, now)), true);
            self.set_key_discard_timer(now, packet.header.space());
        }

        Ok(Some(result.number))
    }

    fn peer_supports_ack_frequency(&self) -> bool {
        self.peer_params.min_ack_delay.is_some()
    }

    fn cid_config(&self) -> Option<(usize, Option<Duration>)> {
        self.paths
            .values()
            .next()
            .map(|p| (p.local_cid.cid_len(), p.local_cid.cid_lifetime()))
    }

    /// Send an IMMEDIATE_ACK frame to the remote endpoint
    ///
    /// According to the spec, this will result in an error if the remote endpoint does not support
    /// the Acknowledgement Frequency extension
    pub(crate) fn immediate_ack(&mut self, path_id: PathId) {
        if let Some(pns) = self.pns_mut(SpaceId::new(self.highest_space, path_id)) {
            pns.immediate_ack_pending = true;
        }
    }

    /// Decodes a packet, returning its decrypted payload, so it can be inspected in tests
    #[cfg(test)]
    pub(crate) fn decode_packet(&self, event: &ConnectionEvent) -> Option<Vec<u8>> {
        let (path_id, first_decode, remaining) = match &event.0 {
            ConnectionEventInner::Datagram(DatagramConnectionEvent {
                path_id,
                first_decode,
                remaining,
                ..
            }) => (path_id, first_decode, remaining),
            _ => return None,
        };

        if remaining.is_some() {
            panic!("Packets should never be coalesced in tests");
        }

        let decrypted_header = self.crypto.unprotect_header(
            first_decode.clone(),
            self.paths.get(*path_id).and_then(|p| p.token()),
        )?;

        let mut packet = decrypted_header.packet?;
        let rx_packet = self
            .pns(SpaceId::new(packet.header.space(), PathId(0)))
            .and_then(|pns| pns.largest_rx_packet);
        self.crypto
            .decrypt_packet_body(
                &mut packet,
                self.multipath_enabled().then_some(*path_id),
                rx_packet,
            )
            .ok()?;

        Some(packet.payload.to_vec())
    }

    /// The number of bytes of packets containing retransmittable frames that have not been
    /// acknowledged or declared lost.
    #[cfg(test)]
    pub(crate) fn bytes_in_flight(&self) -> u64 {
        self.path_data(PathId(0)).in_flight.bytes
    }

    /// Number of bytes worth of non-ack-only packets that may be sent
    #[cfg(test)]
    pub(crate) fn congestion_window(&self) -> u64 {
        self.path_data(PathId(0))
            .congestion
            .window()
            .saturating_sub(self.path_data(PathId(0)).in_flight.bytes)
    }

    /// Whether no timers but keepalive, idle, pushnewcid, and key discard
    /// are running
    #[cfg(test)]
    pub(crate) fn is_idle(&self) -> bool {
        use timer::PathTimer;
        let current_timers = self.timers.values();
        current_timers
            .into_iter()
            .filter(|(timer, _)| {
                !matches!(
                    timer,
                    Timer::Conn(ConnTimer::KeepAlive)
                        | Timer::Conn(ConnTimer::KeyDiscard)
                        | Timer::PerPath(_, PathTimer::Traffic(TrafficTimer::KeepAlive))
                        | Timer::PerPath(_, PathTimer::Base(BaseTimer::PushNewCid))
                )
            })
            .min_by_key(|(_, time)| *time)
            .is_none_or(|(timer, _)| {
                matches!(
                    timer,
                    Timer::Conn(ConnTimer::Idle)
                        | Timer::PerPath(_, PathTimer::Traffic(TrafficTimer::Idle))
                )
            })
    }

    /// Whether explicit congestion notification is in use on outgoing packets.
    #[cfg(test)]
    pub(crate) fn using_ecn(&self) -> bool {
        self.path_data(PathId(0)).sending_ecn
    }

    /// The number of received bytes in the current path
    #[cfg(test)]
    pub(crate) fn total_recvd(&self) -> u64 {
        self.path_data(PathId(0)).total_recvd
    }

    #[cfg(test)]
    pub(crate) fn active_local_cid_seq(&self, path_id: PathId) -> (u64, u64) {
        self.paths
            .get(path_id)
            .map(|path| path.local_cid.active_seq())
            .unwrap_or((0, 0))
    }

    #[cfg(test)]
    #[track_caller]
    pub(crate) fn active_local_path_cid_seq(&self, path_id: u32) -> (u64, u64) {
        self.paths
            .get(PathId(path_id))
            .unwrap()
            .local_cid
            .active_seq()
    }

    /// Instruct the peer to replace previously issued CIDs by sending a NEW_CONNECTION_ID frame
    /// with updated `retire_prior_to` field set to `v`
    #[cfg(test)]
    pub(crate) fn rotate_local_cid(&mut self, path_id: PathId, v: u64, now: Instant) {
        if let Some(path) = self.paths.get_mut(path_id) {
            let n = path.local_cid.assign_retire_seq(v);
            self.endpoint_events
                .push_back(EndpointEventInner::NeedIdentifiers(now, path_id, n));
        }
    }

    /// Check the current active remote CID sequence
    #[cfg(test)]
    pub(crate) fn active_rem_cid_seq(&self, path_id: PathId) -> u64 {
        self.paths
            .get(path_id)
            .map(|p| p.rem_cid.active_seq())
            .unwrap_or(0)
    }

    /// Returns the detected maximum udp payload size for the current path
    #[cfg(test)]
    pub(crate) fn path_mtu(&self) -> u16 {
        self.path_data(PathId(0)).current_mtu()
    }

    /// The destination connection ID this endpoint stamps on packets sent over a path
    ///
    /// Tests use it to blackhole a single path while its siblings survive.
    #[cfg(test)]
    pub(crate) fn active_rem_cid(&self, path_id: PathId) -> Option<ConnectionId> {
        self.paths.get(path_id).and_then(|p| p.rem_cid.active())
    }

    /// Terminate the connection instantly, without sending a close packet
    fn kill(&mut self, reason: ConnectionError) {
        self.drained(Some(reason));
    }

    /// Storage size required for the largest packet known to be supported by all the paths
    ///
    /// Buffers passed to [`Connection::poll_transmit`] should be at least this large.
    pub fn current_max_mtu(&self) -> u16 {
        self.active_paths()
            .map(|(_, d)| d.current_mtu())
            .max()
            .unwrap_or(0)
    }

    /// The maximum datagram payload that may be sent, optionally scoped to a path
    ///
    /// `None` for `path_id` sizes against the connection's most generous MTU. Returns `None` when
    /// the peer does not support datagrams. This is the `&self` core behind [`Datagrams::max_size`].
    fn datagram_max_size(&self, path_id: Option<PathId>) -> Option<usize> {
        // We use the conservative overhead bound for any packet number, reducing the budget by at
        // most 3 bytes, so that PN size fluctuations don't cause users sending maximum-size
        // datagrams to suffer avoidable packet loss.
        let max_size = match path_id {
            Some(path_id) => self.path_ref(path_id).map_or_else(
                || self.current_max_mtu() as usize,
                |data| data.current_mtu() as usize,
            ),
            None => self.current_max_mtu() as usize,
        };
        let max_size = max_size - self.predict_1rtt_overhead(None) - frame::Datagram::SIZE_BOUND;
        let limit = self
            .peer_params
            .max_datagram_frame_size?
            .into_inner()
            .saturating_sub(frame::Datagram::SIZE_BOUND as u64);
        Some(limit.min(max_size as u64) as usize)
    }

    /// Size of non-frame data for a 1-RTT packet
    ///
    /// Quantifies space consumed by the QUIC header and AEAD tag. All other bytes in a packet are
    /// frames. Changes if the length of the remote connection ID changes, which is expected to be
    /// rare. If `pn` is specified, may additionally change unpredictably due to variations in
    /// latency and packet loss.
    fn predict_1rtt_overhead(&self, pn_path: Option<(u64, PathId)>) -> usize {
        let no_pn_len = 4;
        let pn_len = match pn_path {
            Some((pn, path_id)) => self.paths.get(path_id).map_or(no_pn_len, |p| {
                PacketNumber::new(pn, p.pns.largest_acked_packet.unwrap_or(0)).len()
            }),
            // Upper bound
            None => no_pn_len,
        };

        let cid_len = if let Some((_, path_id)) = pn_path {
            self.paths
                .get(path_id)
                .and_then(|p| p.rem_cid.active())
                .map_or(20, |cid| cid.len())
        } else {
            // TODO(@bastienvty): Good idea to check on all paths? Are they all the same length?
            self.paths
                .values()
                .filter_map(|p| p.rem_cid.active())
                .map(|cid| cid.len())
                .max()
                .unwrap_or(20)
        };

        // 1 byte for flags
        1 + cid_len + pn_len + self.tag_len_1rtt()
    }

    fn tag_len_1rtt(&self) -> usize {
        // encryption_keys for Data returns 1-RTT keys if available, otherwise 0-RTT keys
        let key = self
            .crypto
            .encryption_keys(Space::Data, self.side.side())
            .map(|(_, packet, _)| packet);
        // If neither Data nor 0-RTT keys are available, make a reasonable tag length guess. As of
        // this writing, all QUIC cipher suites use 16-byte tags. We could return `None` instead,
        // but that would needlessly prevent sending datagrams during 0-RTT.
        key.map_or(16, |x| x.tag_len())
    }

    fn validate_path(&mut self, path_id: PathId) -> bool {
        let validated = self.path_data_mut(path_id).validate();
        if validated {
            if let Some(scheduler) = self.packet_scheduler.as_mut() {
                scheduler.on_path_validated(path_id);
            }
        }
        validated
    }

    /// Mark the path as validated, and enqueue NEW_TOKEN frames to be sent as appropriate
    fn on_initial_path_validated(&mut self) {
        let path_id = PathId::INITIAL;
        self.validate_path(path_id);
        let remote = self.path_data_mut(path_id).addresses.remote;
        let ConnectionSide::Server { server_config } = &self.side else {
            return;
        };
        let new_tokens = &mut self.spaces[Space::Data as usize].pending.new_tokens;
        new_tokens.clear();
        for _ in 0..server_config.validation_token.sent {
            new_tokens.push(remote);
        }
    }

    /// Set the dscp to use for packets sent by this connection
    pub fn set_dscp(&mut self, dscp: Option<u8>) {
        self.dscp = dscp;
    }

    fn sync_black_hole_timer(&mut self, path_id: PathId) {
        let timeout = self.path_ref(path_id).and_then(|p| {
            if !p.is_validated() || p.is_backup(self.side()) {
                return None;
            }
            p.mtud.black_hole_detection_timeout()
        });
        self.timers
            .set_or_stop((path_id, TrafficTimer::BlackHoleDetection), timeout);
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Connection")
            .field("handshake_cid", &self.handshake.local_cid)
            .finish()
    }
}

/// Fields of `Connection` specific to it being client-side or server-side
enum ConnectionSide {
    Client {
        /// Sent in every outgoing Initial packet. Always empty after Initial keys are discarded
        token: Bytes,
        token_store: Arc<dyn TokenStore>,
        server_name: String,
    },
    Server {
        server_config: Arc<ServerConfig>,
    },
}

impl ConnectionSide {
    fn remote_may_migrate(&self) -> bool {
        match self {
            Self::Server { server_config } => server_config.migration,
            Self::Client { .. } => false,
        }
    }

    fn is_client(&self) -> bool {
        self.side().is_client()
    }

    fn is_server(&self) -> bool {
        self.side().is_server()
    }

    fn side(&self) -> Side {
        match *self {
            Self::Client { .. } => Side::Client,
            Self::Server { .. } => Side::Server,
        }
    }
}

impl From<SideArgs> for ConnectionSide {
    fn from(side: SideArgs) -> Self {
        match side {
            SideArgs::Client {
                token_store,
                server_name,
            } => Self::Client {
                token: token_store.take(&server_name).unwrap_or_default(),
                token_store,
                server_name,
            },
            SideArgs::Server {
                server_config,
                pref_addr_cid: _,
                path_validated: _,
            } => Self::Server { server_config },
        }
    }
}

/// Parameters to `Connection::new` specific to it being client-side or server-side
pub(crate) enum SideArgs {
    Client {
        token_store: Arc<dyn TokenStore>,
        server_name: String,
    },
    Server {
        server_config: Arc<ServerConfig>,
        pref_addr_cid: Option<ConnectionId>,
        path_validated: bool,
    },
}

impl SideArgs {
    pub(crate) fn pref_addr_cid(&self) -> Option<ConnectionId> {
        match *self {
            Self::Client { .. } => None,
            Self::Server { pref_addr_cid, .. } => pref_addr_cid,
        }
    }

    pub(crate) fn path_validated(&self) -> bool {
        match *self {
            Self::Client { .. } => true,
            Self::Server { path_validated, .. } => path_validated,
        }
    }

    pub(crate) fn side(&self) -> Side {
        match *self {
            Self::Client { .. } => Side::Client,
            Self::Server { .. } => Side::Server,
        }
    }
}

struct HandshakeState {
    /// Packet number space for Initial packets, live until the Initial space is discarded
    initial: Option<Box<PacketNumberSpace>>,
    /// Packet number space for Handshake packets, live until the Handshake space is discarded
    handshake: Option<Box<PacketNumberSpace>>,

    /// The CID we initially chose, for use during the handshake
    local_cid: ConnectionId,
    /// The CID the peer initially chose, for use during the handshake
    rem_cid: ConnectionId,
    /// Remote address used during the handshake, stored so that `disable_active_migration`
    /// can be enforced even after the initial path is closed for the client
    rem_addr: SocketAddr,

    /// Source ConnectionId of the first packet received from the peer
    orig_rem_cid: ConnectionId,
    /// Destination ConnectionId sent by the client on the first Initial
    initial_dst_cid: ConnectionId,
    /// The value that the server included in the Source Connection ID field of a Retry packet, if
    /// one was received
    retry_src_cid: Option<ConnectionId>,
}

impl HandshakeState {
    fn new_rem_cid(&mut self, new: ConnectionId) {
        self.rem_cid = new;
        self.orig_rem_cid = new;
    }

    fn pns(&self, space: Space) -> Option<&PacketNumberSpace> {
        match space {
            Space::Initial => self.initial.as_deref(),
            Space::Handshake => self.handshake.as_deref(),
            Space::Data => None,
        }
    }

    fn pns_mut(&mut self, space: Space) -> Option<&mut PacketNumberSpace> {
        match space {
            Space::Initial => self.initial.as_deref_mut(),
            Space::Handshake => self.handshake.as_deref_mut(),
            Space::Data => None,
        }
    }

    /// Resets the Initial packet number space after receiving a Retry packet
    ///
    /// Preserves `next_packet_number` so that packet numbers already sent in the
    /// original Initial flight are not reused, as required by RFC 9000 §17.2.5.
    fn retry(&mut self, next_packet_number: u64, now: Instant, rng: &mut (impl Rng + ?Sized)) {
        let mut pns = PacketNumberSpace::new(now, Space::Initial, rng);
        pns.next_packet_number = next_packet_number;
        self.initial = Some(Box::new(pns));
    }

    /// Drops the packet number space of a discarded space, returning it
    ///
    /// Discarding the Handshake space also drops a still-live Initial space, as the
    /// handshake is over.
    fn discard(&mut self, space: Space) -> Option<Box<PacketNumberSpace>> {
        match space {
            Space::Initial => self.initial.take(),
            Space::Handshake => {
                self.initial = None;
                self.handshake.take()
            }
            Space::Data => None,
        }
    }
}

/// Reasons why a connection might be lost
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ConnectionError {
    /// The peer doesn't implement any supported version
    #[error("peer doesn't implement any supported version")]
    VersionMismatch,
    /// The peer violated the QUIC specification as understood by this implementation
    #[error(transparent)]
    TransportError(#[from] TransportError),
    /// The peer's QUIC stack aborted the connection automatically
    #[error("aborted by peer: {0}")]
    ConnectionClosed(ConnectionClose),
    /// The peer closed the connection
    #[error("closed by peer: {0}")]
    ApplicationClosed(ApplicationClose),
    /// The peer is unable to continue processing this connection, usually due to having restarted
    #[error("reset by peer")]
    Reset,
    /// Communication with the peer has lapsed for longer than the negotiated idle timeout
    ///
    /// If neither side is sending keep-alives, a connection will time out after a long enough idle
    /// period even if the peer is still reachable. See also [`TransportConfig::max_idle_timeout()`]
    /// and [`TransportConfig::keep_alive_interval()`].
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

impl From<Close> for ConnectionError {
    fn from(x: Close) -> Self {
        match x {
            Close::Connection(reason) => Self::ConnectionClosed(reason),
            Close::Application(reason) => Self::ApplicationClosed(reason),
        }
    }
}

// For compatibility with API consumers
impl From<ConnectionError> for io::Error {
    fn from(x: ConnectionError) -> Self {
        use ConnectionError::*;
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
        reason: ConnectionError,
    },
    /// Stream events
    Stream(StreamEvent),
    /// One or more application datagrams have been received
    DatagramReceived,
    /// One or more application datagrams have been sent after blocking
    DatagramsUnblocked,
    /// A path event occurred
    Path(PathEvent),
    /// A steering group event occurred
    Group(GroupEvent),
}

fn instant_saturating_sub(x: Instant, y: Instant) -> Duration {
    if x > y { x - y } else { Duration::ZERO }
}

fn get_max_ack_delay(params: &TransportParameters) -> Duration {
    Duration::from_micros(params.max_ack_delay.0 * 1000)
}

// Prevents overflow and improves behavior in extreme circumstances
const MAX_BACKOFF_EXPONENT: u32 = 16;

/// Minimal remaining size to allow packet coalescing, excluding cryptographic tag
///
/// This must be at least as large as the header for a well-formed empty packet to be coalesced,
/// plus some space for frames. We only care about handshake headers because short header packets
/// necessarily have smaller headers, and initial packets are only ever the first packet in a
/// datagram (because we coalesce in ascending packet space order and the only reason to split a
/// packet is when packet space changes).
const MIN_PACKET_SPACE: usize = MAX_HANDSHAKE_OR_0RTT_HEADER_SIZE + 32;

/// Largest amount of space that could be occupied by a Handshake or 0-RTT packet's header
///
/// Excludes packet-type-specific fields such as packet number or Initial token
// https://www.rfc-editor.org/rfc/rfc9000.html#name-0-rtt: flags + version + dcid len + dcid +
// scid len + scid + length + pn
const MAX_HANDSHAKE_OR_0RTT_HEADER_SIZE: usize =
    1 + 4 + 1 + MAX_CID_SIZE + 1 + MAX_CID_SIZE + VarInt::from_u32(u16::MAX as u32).size() + 4;

/// Compute the negotiated idle timeout based on local and remote max_idle_timeout transport parameters.
///
/// According to the definition of max_idle_timeout, a value of `0` means the timeout is disabled; see <https://www.rfc-editor.org/rfc/rfc9000#section-18.2-4.4.1.>
///
/// According to the negotiation procedure, either the minimum of the timeouts or one specified is used as the negotiated value; see <https://www.rfc-editor.org/rfc/rfc9000#section-10.1-2.>
///
/// Returns the negotiated idle timeout as a `Duration`, or `None` when both endpoints have opted out of idle timeout.
fn negotiate_max_idle_timeout(x: Option<VarInt>, y: Option<VarInt>) -> Option<Duration> {
    match (x, y) {
        (Some(VarInt(0)) | None, Some(VarInt(0)) | None) => None,
        (Some(VarInt(0)) | None, Some(y)) => Some(Duration::from_millis(y.0)),
        (Some(x), Some(VarInt(0)) | None) => Some(Duration::from_millis(x.0)),
        (Some(x), Some(y)) => Some(Duration::from_millis(cmp::min(x, y).0)),
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::PathId {}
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiate_max_idle_timeout_commutative() {
        let test_params = [
            (None, None, None),
            (None, Some(VarInt(0)), None),
            (None, Some(VarInt(2)), Some(Duration::from_millis(2))),
            (Some(VarInt(0)), Some(VarInt(0)), None),
            (
                Some(VarInt(2)),
                Some(VarInt(0)),
                Some(Duration::from_millis(2)),
            ),
            (
                Some(VarInt(1)),
                Some(VarInt(4)),
                Some(Duration::from_millis(1)),
            ),
        ];

        for (left, right, result) in test_params {
            assert_eq!(negotiate_max_idle_timeout(left, right), result);
            assert_eq!(negotiate_max_idle_timeout(right, left), result);
        }
    }
}
