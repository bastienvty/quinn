use bytes::{Bytes, BytesMut};
use frame::StreamMetaVec;
use std::{
    cmp,
    collections::{VecDeque, hash_map::Entry},
    convert::TryFrom,
    fmt, io, mem,
    net::SocketAddr,
    sync::Arc,
};

use rand::{Rng, SeedableRng, rngs::StdRng};
use rustc_hash::FxHashMap;

use thiserror::Error;
use tracing::{debug, error, trace, trace_span, warn};

use crate::{
    Dir, Duration, EndpointConfig, Frame, FrameType, INITIAL_MTU, Instant, MAX_CID_SIZE,
    MAX_STREAM_COUNT, MIN_INITIAL_SIZE, Side, StreamId, TIMER_GRANULARITY, TokenStore, Transmit,
    TransportError, TransportErrorCode, VarInt,
    cid_generator::ConnectionIdGenerator,
    cid_queue::CidQueue,
    coding::BufMutExt,
    config::{ServerConfig, TransportConfig},
    connection::{paths::PathState, stats::DeliveryRateStats},
    crypto::{self, KeyPair, Keys, PacketKey},
    endpoint::FourTuple,
    frame::{
        self, Ack, AckFrequency, ApplicationClose, Close, ConnectionClose, Crypto, Datagram,
        FrameStruct, NewConnectionId, NewToken, PathAbandon, PathStatus, RetireConnectionId,
    },
    packet::{
        Epoch, FixedLengthConnectionIdParser, Header, InitialHeader, InitialPacket, LongType,
        Packet, PacketNumber, PartialDecode,
    },
    range_set::ArrayRangeSet,
    shared::{
        ConnectionEvent, ConnectionEventInner, ConnectionId, DatagramConnectionEvent, EcnCodepoint,
        EndpointEvent, EndpointEventInner,
    },
    token::{ResetToken, Token, TokenPayload},
    transport_parameters::TransportParameters,
};

mod ack_frequency;
use ack_frequency::AckFrequencyState;

mod assembler;
pub use assembler::Chunk;

mod cid_state;
use cid_state::CidState;

mod datagrams;
use datagrams::DatagramState;
pub use datagrams::{Datagrams, SendDatagramError};

mod mtud;
mod pacing;

mod packet_builder;
use packet_builder::PacketBuilder;

mod packet_crypto;
use packet_crypto::{PrevCrypto, ZeroRttCrypto};

mod paths;
use paths::PathData;
pub use paths::{
    ClosePathError, MaxPathIdError, PathError, PathEvent, PathId, PathStatusType, RttEstimator,
};

pub(crate) mod qlog;

mod send_buffer;

mod spaces;
#[cfg(fuzzing)]
pub use spaces::Retransmits;
#[cfg(not(fuzzing))]
use spaces::Retransmits;
use spaces::{PacketNumberSpace, PacketSpace, SendableFrames, SentPacket, ThinRetransmits};

mod stats;
pub use stats::{ConnectionStats, FrameStats, PathStats, UdpStats};

mod streams;
#[cfg(fuzzing)]
pub use streams::StreamsState;
#[cfg(not(fuzzing))]
use streams::StreamsState;
pub use streams::{
    Chunks, ClosedStream, FinishError, ReadError, ReadableError, RecvStream, SendStream,
    ShouldTransmit, StreamEvent, Streams, WriteError, Written,
};

mod timer;
use crate::congestion::Controller;
use timer::{Timer, TimerTable};

mod delivery_rate;
pub use delivery_rate::RateSampler;

#[cfg(feature = "recv-ts")]
pub(crate) mod ack_recv_timestamp;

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
    crypto: Box<dyn crypto::Session>,
    /// The CID we initially chose, for use during the handshake
    handshake_cid: ConnectionId,
    /// The CID the peer initially chose, for use during the handshake
    rem_handshake_cid: ConnectionId,
    paths: FxHashMap<PathId, PathState>,
    /// Incremented every time we see a new path
    ///
    /// Stored separately from `path.generation` to account for aborted migrations
    path_migration_counter: FxHashMap<PathId, u64>,
    /// Whether MTU detection is supported in this environment
    allow_mtud: bool,
    state: State,
    side: ConnectionSide,
    /// Whether or not 0-RTT was enabled during the handshake. Does not imply acceptance.
    zero_rtt_enabled: bool,
    /// Set if 0-RTT is supported, then cleared when no longer needed.
    zero_rtt_crypto: Option<ZeroRttCrypto>,
    key_phase: bool,
    /// How many packets are in the current key phase. Used only for `Data` space.
    key_phase_size: u64,
    /// Transport parameters set by the peer
    peer_params: TransportParameters,
    /// Source ConnectionId of the first packet received from the peer
    orig_rem_cid: ConnectionId,
    /// Destination ConnectionId sent by the client on the first Initial
    initial_dst_cid: ConnectionId,
    /// The value that the server included in the Source Connection ID field of a Retry packet, if
    /// one was received
    retry_src_cid: Option<ConnectionId>,
    /// Reset tokens per-path for stateless reset detection
    ///
    /// Only one token is stored per path ID as only one active CID is supported per path.
    /// As soon as a new CID becomes active through rotation or retirement, the previously used
    /// CID is automatically retired.
    stateless_reset_tokens: FxHashMap<PathId, ResetToken>,
    events: VecDeque<Event>,
    endpoint_events: VecDeque<EndpointEventInner>,
    /// Whether the spin bit is in use for this connection
    spin_enabled: bool,
    /// Outgoing spin bit state
    spin: bool,
    /// Packet spaces for each epoch and path combination (MPNS)
    spaces: [PacketSpace; 3],
    /// Highest usable epoch
    highest_epoch: Epoch,
    /// 1-RTT keys used prior to a key update
    prev_crypto: Option<PrevCrypto>,
    /// 1-RTT keys to be used for the next key update
    ///
    /// These are generated in advance to prevent timing attacks and/or DoS by third-party attackers
    /// spoofing key updates.
    next_crypto: Option<KeyPair<Box<dyn PacketKey>>>,
    accepted_0rtt: bool,
    /// Whether the idle timer should be reset the next time an ack-eliciting packet is transmitted.
    permit_idle_reset: bool,
    /// Negotiated idle timeout
    idle_timeout: Option<Duration>,
    timers: TimerTable,
    /// Number of packets received which could not be authenticated
    authentication_failures: u64,
    /// Why the connection was lost, if it has been
    error: Option<ConnectionError>,

    close: bool,

    //
    // ACK frequency
    //
    ack_frequency: AckFrequencyState,

    //
    // Congestion Control
    //
    /// Whether the most recently received packet had an ECN codepoint set
    receiving_ecn: bool,
    /// Number of packets authenticated
    total_authed_packets: u64,
    /// Whether the connection is in a state where no application data can be sent
    /// (i.e., the connection is draining or closed).
    ///
    /// This is combined with the per-path rate sampler's app-limited state to determine
    /// if a path is app-limited when notifying the congestion controller. A path is
    /// app-limited when the connection is closing or when there is no application data
    /// available to send (while not congestion-blocked). This state persists until new
    /// application data is sent and acknowledged.
    app_limited: bool,
    streams: StreamsState,
    /// Surplus remote CIDs for future use on new paths
    rem_cids: FxHashMap<PathId, CidQueue>,
    // Attributes of CIDs generated by local peer
    local_cid_states: FxHashMap<PathId, CidState>,
    /// State of the unreliable datagram extension
    datagrams: DatagramState, // TODO(@bastienvty): move to PathData for multipath QoS?
    /// Connection level statistics
    stats: ConnectionStats,
    /// QUIC version used for the connection.
    version: u32,
    /// DSCP value used by the connection
    dscp: Option<u8>,

    //
    // MPQUIC
    //
    packet_scheduler: Option<Box<dyn crate::scheduler::PacketScheduler>>,
    local_max_path_id: PathId,
    rem_max_path_id: PathId,
    abandoned_paths: Vec<PathId>, // ArrayRangeSet?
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
        let initial_path_id = PathId::INITIAL;
        let initial_path = PathState {
            data: PathData::new(
                addresses,
                allow_mtud,
                None,
                0,
                now,
                &config,
                initial_path_id,
            ),
            prev: None,
        };
        let initial_space = PacketSpace {
            crypto: Some(crypto.initial_keys(&init_cid, side)),
            ..PacketSpace::new(now, Epoch::Initial, &mut rng)
        };
        #[cfg(test)]
        let data_space = match config.deterministic_packet_numbers {
            false => PacketSpace::new(now, Epoch::Data, &mut rng),
            true => PacketSpace::new_deterministic(now, Epoch::Data),
        };
        #[cfg(not(test))]
        let data_space = PacketSpace::new(now, Epoch::Data, &mut rng);
        let state = State::Handshake(state::Handshake {
            rem_cid_set: side.is_server(),
            expected_token: Bytes::new(),
            client_hello: None,
        });
        let mut this = Self {
            endpoint_config,
            crypto,
            handshake_cid: loc_cid,
            rem_handshake_cid: rem_cid,
            local_cid_states: FxHashMap::from_iter([(
                initial_path_id,
                CidState::new(
                    cid_gen.cid_len(),
                    cid_gen.cid_lifetime(),
                    now,
                    if pref_addr_cid.is_some() { 2 } else { 1 },
                ),
            )]),

            paths: FxHashMap::from_iter([(initial_path_id, initial_path)]),
            path_migration_counter: FxHashMap::from_iter([(initial_path_id, 0)]),
            allow_mtud,
            state,
            side: connection_side,
            zero_rtt_enabled: false,
            zero_rtt_crypto: None,
            key_phase: false,
            // A small initial key phase size ensures peers that don't handle key updates correctly
            // fail sooner rather than later. It's okay for both peers to do this, as the first one
            // to perform an update will reset the other's key phase size in `update_keys`, and a
            // simultaneous key update by both is just like a regular key update with a really fast
            // response. Inspired by quic-go's similar behavior of performing the first key update
            // at the 100th short-header packet.
            key_phase_size: rng.random_range(10..1000),
            peer_params: TransportParameters::default(),
            orig_rem_cid: rem_cid,
            initial_dst_cid: init_cid,
            retry_src_cid: None,
            stateless_reset_tokens: FxHashMap::default(),
            events: VecDeque::new(),
            endpoint_events: VecDeque::new(),
            spin_enabled: config.allow_spin && rng.random_ratio(7, 8),
            spin: false,
            spaces: [
                initial_space,
                PacketSpace::new(now, Epoch::Handshake, &mut rng),
                data_space,
            ],
            highest_epoch: Epoch::Initial,
            prev_crypto: None,
            next_crypto: None,
            accepted_0rtt: false,
            permit_idle_reset: true,
            idle_timeout: match config.max_idle_timeout {
                None | Some(VarInt(0)) => None,
                Some(dur) => Some(Duration::from_millis(dur.0)),
            },
            timers: TimerTable::default(),
            authentication_failures: 0,
            error: None,

            close: false,

            ack_frequency: AckFrequencyState::new(get_max_ack_delay(
                &TransportParameters::default(),
            )),

            app_limited: false,
            receiving_ecn: false,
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
            rem_cids: FxHashMap::from_iter([(initial_path_id, CidQueue::new(rem_cid))]),
            rng,
            stats: ConnectionStats::default(),
            version,
            dscp,
            // We don't know yet if multipath is enabled, only after handling the peer parameters
            // will we be able to determine if we need a packet scheduler.
            packet_scheduler: None,
            local_max_path_id: initial_path_id,
            rem_max_path_id: initial_path_id,
            abandoned_paths: Vec::new(),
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
    fn path(&self, path_id: PathId) -> Option<&PathData> {
        self.paths.get(&path_id).map(|path_state| &path_state.data)
    }

    /// Gets a mutable reference to the [`PathData`] for a [`PathId`]
    fn path_mut(&mut self, path_id: PathId) -> Option<&mut PathData> {
        self.paths
            .get_mut(&path_id)
            .map(|path_state| &mut path_state.data)
    }

    /// Gets the [`PathData`] for a known [`PathId`].
    ///
    /// Will panic if the path_id does not reference any known path.
    #[track_caller]
    fn path_data(&self, path_id: PathId) -> &PathData {
        &self.paths.get(&path_id).expect("unknown path").data
    }

    #[track_caller]
    fn path_data_mut(&mut self, path_id: PathId) -> &mut PathData {
        &mut self.paths.get_mut(&path_id).expect("unknown path").data
    }

    fn priority_path(&self) -> Option<PathId> {
        if !self.multipath_enabled() {
            return Some(PathId::INITIAL);
        }
        for (&path_id, path) in self.paths.iter() {
            if self.abandoned_paths.contains(&path_id)
                || Some(path_id) > self.negotiated_max_path_id()
            {
                continue;
            }
            if path.data.challenge_pending || !path.data.path_responses.is_empty() {
                return Some(path_id);
            }
            // Send PATH_ACK only to the corresponding path or if there is a ping pending requested by
            // the application
            if let Some(pns) = self.spaces[Epoch::Data].pns(path_id) {
                if pns.pending_acks.can_send()
                    || pns.immediate_ack_pending
                    || pns.ping_pending.contains(&path_id)
                {
                    return Some(path_id);
                }
            }
        }
        None
    }

    /// Schedule a path for packet transmission using the configured packet scheduler
    fn schedule_path(&mut self) -> Option<PathId> {
        // First handle priority paths (those with pending challenges or ACKs)
        if let Some(priority_path) = self.priority_path() {
            return Some(priority_path);
        }

        // If no packet scheduler is configured, it was not set correctly,
        // fall back to using the initial path
        let scheduler = self.packet_scheduler.as_mut()?;

        // Preferring available over backup
        let mut has_available = false;
        let mut paths_to_schedule = Vec::new();

        for (&path_id, path) in &self.paths {
            if !self.abandoned_paths.contains(&path_id) && path.data.validated {
                let status = path.data.path_status.effective_status();
                let is_available = matches!(status, PathStatusType::Available);

                if is_available && !has_available {
                    // First available path found, clear any backup paths
                    has_available = true;
                    paths_to_schedule.clear();
                    paths_to_schedule.push((path_id, &path.data.rtt));
                } else if is_available == has_available {
                    paths_to_schedule.push((path_id, &path.data.rtt));
                }
            }
        }

        if paths_to_schedule.is_empty() {
            return None;
        }

        // Use the packet scheduler to select the best path
        scheduler.schedule(paths_to_schedule).ok()
    }

    fn ensure_path(
        &mut self,
        path_id: PathId,
        local: SocketAddr,
        remote: SocketAddr,
        now: Instant,
        pn: Option<u64>,
    ) {
        match self.paths.entry(path_id) {
            Entry::Vacant(vacant_entry) => {
                let peer_max_udp_payload_size =
                    u16::try_from(self.peer_params.max_udp_payload_size.into_inner())
                        .unwrap_or(u16::MAX);
                let generation = *self.path_migration_counter.entry(path_id).or_default();
                let mut data = PathData::new(
                    FourTuple { remote, local },
                    self.allow_mtud,
                    Some(peer_max_udp_payload_size),
                    generation,
                    now,
                    &self.config,
                    path_id,
                );

                data.challenge = Some(self.rng.random());
                data.challenge_pending = true;
                vacant_entry.insert(PathState { data, prev: None });

                let mut pn_space = PacketNumberSpace::new(now, Epoch::Data, &mut self.rng);
                if let Some(pn) = pn {
                    pn_space.dedup.insert(pn);
                }
                self.spaces[Epoch::Data].pns.insert(path_id, pn_space);

                self.timers.set(
                    Timer::PathValidation(path_id),
                    now + 3 * self.pto(Epoch::Data, path_id),
                );
            }
            Entry::Occupied(_) => {}
        }
    }

    /// Returns the current [`PathStatusType`] of a path
    pub fn path_status(&self, path_id: PathId) -> Result<PathStatusType, ClosePathError> {
        self.path(path_id)
            .map(|path| path.path_status.local_status())
            .ok_or(ClosePathError::AlreadyClosed)
    }

    /// Sets the current [`PathStatusType`] of a path
    ///
    /// Should never be called if multipath is not enabled.
    /// Returns the previous status on success.
    pub fn set_path_status(
        &mut self,
        path_id: PathId,
        status: PathStatusType,
    ) -> Result<PathStatusType, ClosePathError> {
        match self
            .path_mut(path_id)
            .map(|path| path.path_status.set_local_status(status))
        {
            Some(prev_status) => {
                self.spaces[Epoch::Data]
                    .pending
                    .path_status_updates
                    .insert(path_id);
                Ok(prev_status)
            }
            None => Err(ClosePathError::AlreadyClosed),
        }
    }

    /// Returns the current remote [`PathStatusType`] of a path
    pub fn remote_path_status(&self, path_id: PathId) -> Option<PathStatusType> {
        self.path(path_id)
            .map(|path| path.path_status.remote_status())?
    }

    /// Opens a new path
    pub fn open_path(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
        now: Instant,
    ) -> Result<PathId, PathError> {
        if !self.multipath_enabled() {
            return Err(PathError::MultipathNotNegotiated);
        }
        if self.side.is_server() {
            return Err(PathError::ServerNotAllowed);
        }

        let max_abandoned = self.abandoned_paths.iter().max().copied();
        let max_used = self.paths.keys().max().copied();
        let path_id = match max_abandoned.max(max_used) {
            Some(path_id) => path_id.saturating_add(1u32),
            None => return Err(PathError::NotFound), // should never happen
        };

        if Some(path_id) > self.negotiated_max_path_id() {
            let err =
                MaxPathIdError::compare(path_id, self.local_max_path_id, self.rem_max_path_id);
            if matches!(err, MaxPathIdError::Both | MaxPathIdError::Remote) {
                self.spaces[Epoch::Data].pending.paths_blocked = true;
            }
            return Err(PathError::MaxPathIdReached(err));
        }

        if self.rem_cids.get(&path_id).map(CidQueue::active).is_none() {
            self.spaces[Epoch::Data]
                .pending
                .path_cids_blocked
                .insert(path_id);
            return Err(PathError::RemoteCidsExhausted);
        }

        self.ensure_path(path_id, local, remote, now, None);

        Ok(path_id)
    }

    /// Sets the local address of a path
    pub fn set_path_local_address(
        &mut self,
        path_id: PathId,
        local: SocketAddr,
    ) -> Result<(), PathError> {
        if !self.multipath_enabled() {
            return Err(PathError::MultipathNotNegotiated);
        }
        let path = self.paths.get_mut(&path_id).ok_or(PathError::NotFound)?;
        path.data.addresses.local = local;
        Ok(())
    }

    /// List of currently active paths
    pub fn paths(&self) -> Vec<PathId> {
        self.paths.keys().copied().collect()
    }

    /// Closes a path
    ///
    /// Should never be called if multipath is not enabled or it will simply return `Ok(())`.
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

        if self.paths.keys().count() < 2 && self.paths.contains_key(&path_id) {
            return Err(ClosePathError::LastPath);
        }

        self.spaces[Epoch::Data]
            .pending
            .path_abandons
            .insert(path_id, error_code);
        self.abandoned_paths.push(path_id);

        self.timers.set(
            Timer::PathNotAbandon(path_id),
            now + 3 * self.pto_max_path(Epoch::Data),
        );

        Ok(())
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
        self.timers.next_timeout()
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

        if let Some(err) = self.error.take() {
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
            pending: &mut self.spaces[Epoch::Data].pending,
        }
    }

    /// Provide control over streams
    #[must_use]
    pub fn send_stream(&mut self, id: StreamId) -> SendStream<'_> {
        assert!(id.dir() == Dir::Bi || id.initiator() == self.side.side());
        SendStream {
            id,
            state: &mut self.streams,
            pending: &mut self.spaces[Epoch::Data].pending,
            conn_state: &self.state,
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
    /// If multipath is enabled, this is where the packet scheduling happens.
    #[must_use]
    pub fn poll_transmit(
        &mut self,
        now: Instant,
        max_datagrams: usize,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        assert!(max_datagrams != 0);
        let max_datagrams = match self.config.enable_segmentation_offload {
            false => 1,
            true => max_datagrams,
        };

        // TODO(@bastienvty): Handle other path IDs than 0 or just remove it
        if let Some(challenge) = self.send_path_challenge(now, PathId(0), buf) {
            return Some(challenge);
        }

        // Use packet scheduler to select the best path for transmission
        let path_id = match self.schedule_path() {
            Some(path_id) => path_id,
            None => self.paths.keys().copied().next()?,
        };

        let has_available_path = self
            .paths
            .values()
            .any(|path| path.data.path_status.effective_status() == PathStatusType::Available);

        let mut num_datagrams = 0;
        // Position in `buf` of the first byte of the current UDP datagram. When coalescing QUIC
        // packets, this can be earlier than the start of the current QUIC packet.
        let mut datagram_start = 0;
        let mut segment_size = usize::from(self.path_data(path_id).current_mtu());

        // If we need to send a probe, make sure we have something to send.
        for epoch in Epoch::iter() {
            let request_immediate_ack = epoch == Epoch::Data && self.peer_supports_ack_frequency();
            self.spaces[epoch].maybe_queue_probe(path_id, request_immediate_ack, &self.streams);
        }

        // Check whether we need to send a close message
        let close = match self.state {
            State::Drained => {
                self.app_limited = true;
                return None;
            }
            State::Draining | State::Closed(_) => {
                // self.close is only reset once the associated packet had been
                // encoded successfully
                if !self.close {
                    self.app_limited = true;
                    return None;
                }
                true
            }
            _ => false,
        };

        // Check whether we need to send an ACK_FREQUENCY frame
        // TODO(@bastienvty): Do it for all paths, not just the selected one
        if let Some(config) = &self.config.ack_frequency_config {
            self.spaces[Epoch::Data].pending.ack_frequency =
                self.ack_frequency.should_send_ack_frequency(
                    self.path_data(path_id).rtt.get(),
                    config,
                    &self.peer_params,
                ) && self.highest_epoch == Epoch::Data
                    && self.peer_supports_ack_frequency();
        }

        // Reserving capacity can provide more capacity than we asked for. However, we are not
        // allowed to write more than `segment_size`. Therefore the maximum capacity is tracked
        // separately.
        let mut buf_capacity = 0;

        let mut coalesce = true;
        let mut builder_storage: Option<PacketBuilder> = None;
        let mut sent_frames = SentFrames::default();
        let mut pad_datagram = false;
        let mut pad_datagram_to_mtu = false;
        let mut congestion_blocked = false;

        let mut only_sent_ack = true;

        // Check if there is at least one active CID to use for sending
        let Some(rem_cid) = self.rem_cids.get(&path_id).map(CidQueue::active) else {
            let err = PathError::RemoteCidsExhausted;
            if !self.abandoned_paths.contains(&path_id) {
                debug!(?err, %path_id, "no active CID for path");
                self.events.push_back(Event::Path(PathEvent::LocallyClosed {
                    id: path_id,
                    error: err,
                }));
                // Locally we should have refused to open this path, the remote should
                // have given us CIDs for this path before opening it. So we can always
                // abandon this here.
                let _ = self.close_path_inner(
                    now,
                    path_id,
                    TransportErrorCode::NO_CID_AVAILABLE_FOR_PATH,
                );
                self.spaces[Epoch::Data]
                    .pending
                    .path_cids_blocked
                    .insert(path_id);
                return None;
            } else {
                trace!(?path_id, "remote CIDs retired for abandoned path");
                return None;
            }
        };

        // Iterate over all epochs and find data to send
        let mut epoch_idx = 0;
        let epochs = [Epoch::Initial, Epoch::Handshake, Epoch::Data];
        // This loop will potentially spend multiple iterations in the same `Epoch`,
        // so we cannot trivially rewrite it to take advantage of `Epoch::iter()`.
        while epoch_idx < epochs.len() {
            if self.paths.get(&path_id).is_none() {
                // The path was removed while processing
                break;
            }
            // Is the path backup when available paths exist?
            let is_backup = has_available_path
                && self.path_data(path_id).path_status.effective_status() == PathStatusType::Backup;

            let epoch = epochs[epoch_idx];
            // Number of bytes available for frames if this is a 1-RTT packet. We're guaranteed to
            // be able to send an individual frame at least this large in the next 1-RTT
            // packet. This could be generalized to support every space, but it's only needed to
            // handle large fixed-size frames, which only exist in 1-RTT (application datagrams). We
            // don't account for coalesced packets potentially occupying space because frames can
            // always spill into the next datagram.
            let pn = self.spaces[Epoch::Data]
                .ensure_pns(Epoch::Data, path_id, &mut self.rng)
                .peek();
            let frame_space_1rtt =
                segment_size.saturating_sub(self.predict_1rtt_overhead(Some((pn, path_id))));

            // Is there data or a close message to send in this space?
            let can_send = self.space_can_send(epoch, path_id, frame_space_1rtt, is_backup);
            if can_send.is_empty() && (!close || self.spaces[epoch].crypto.is_none()) {
                epoch_idx += 1;
                continue;
            }

            // By using `ensure_pns`, we guarantee that the packet number space exists for this epoch and path.
            // This allows us to safely unwrap `pns_mut` or `pns` later.
            let mut ack_eliciting = self.spaces[epoch]
                .ensure_pns(epoch, path_id, &mut self.rng)
                .ping_pending
                .contains(&path_id)
                || self.spaces[epoch]
                    .ensure_pns(epoch, path_id, &mut self.rng)
                    .immediate_ack_pending;
            if !is_backup {
                ack_eliciting |= !self.spaces[epoch].pending.is_empty(&self.streams)
            }

            if epoch == Epoch::Data {
                let frame = self.can_send_1rtt(path_id, frame_space_1rtt, is_backup);
                ack_eliciting |= frame.other | frame.path_exclusive;
            }

            pad_datagram_to_mtu |= epoch == Epoch::Data && self.config.pad_to_mtu;

            // Can we append more data into the current buffer?
            // It is not safe to assume that `buf.len()` is the end of the data,
            // since the last packet might not have been finished.
            // We predict the end of the current packet by checking the `builder_storage`
            // and `buf` length.
            let buf_end = if let Some(builder) = &builder_storage {
                buf.len().max(builder.min_size) + builder.tag_len
            } else {
                buf.len()
            };

            let tag_len = if let Some(ref crypto) = self.spaces[epoch].crypto {
                crypto.packet.local.tag_len()
            } else if epoch == Epoch::Data {
                self.zero_rtt_crypto.as_ref().expect(
                    "sending packets in the application data space requires known 0-RTT or 1-RTT keys",
                ).packet.tag_len()
            } else {
                unreachable!("tried to send {:?} packet without keys", epoch)
            };

            // Start a new UDP datagram
            if !coalesce || buf_capacity - buf_end < MIN_PACKET_SPACE + tag_len {
                // We need to send 1 more datagram and extend the buffer for that.

                // Is 1 more datagram allowed?
                if num_datagrams >= max_datagrams {
                    // No more datagrams allowed
                    break;
                }

                // Anti-amplification is only based on `total_sent`, which gets
                // updated at the end of this method. Therefore we pass the amount
                // of bytes for datagrams that are already created, as well as 1 byte
                // for starting another datagram. If there is any anti-amplification
                // budget left, we always allow a full MTU to be sent
                // (see https://github.com/quinn-rs/quinn/issues/1082)
                if self.side.is_server()
                    && self.path_data(path_id).anti_amplification_blocked(
                        segment_size as u64 * (num_datagrams as u64) + 1,
                    )
                {
                    trace!("blocked by anti-amplification");
                    break;
                }

                // Congestion control and pacing checks
                // Tail loss probes must not be blocked by congestion, or a deadlock could arise
                if ack_eliciting && self.spaces[epoch].pns(path_id).unwrap().loss_probes == 0 {
                    // Assume the current packet will get padded to fill the segment
                    let untracked_bytes = if let Some(builder) = &builder_storage {
                        buf_capacity - builder.partial_encode.start
                    } else {
                        0
                    } as u64;
                    debug_assert!(untracked_bytes <= segment_size as u64);

                    let bytes_to_send = segment_size as u64 + untracked_bytes;
                    let path_data = self.path_data_mut(path_id);
                    if path_data.in_flight.bytes + bytes_to_send >= path_data.congestion.window() {
                        epoch_idx += 1;
                        congestion_blocked = true;
                        // We continue instead of breaking here in order to avoid
                        // blocking loss probes queued for higher spaces.
                        trace!("blocked by congestion control");
                        continue;
                    }

                    // Check whether the next datagram is blocked by pacing
                    let smoothed_rtt = path_data.rtt.get();
                    let current_mtu = path_data.current_mtu();
                    if let Some(delay) =
                        path_data
                            .congestion
                            .delay(smoothed_rtt, bytes_to_send, current_mtu, now)
                    {
                        self.timers.set(Timer::Pacing, delay);
                        congestion_blocked = true;
                        // Loss probes should be subject to pacing, even though
                        // they are not congestion controlled.
                        trace!("blocked by pacing");
                        break;
                    }
                }

                // Finish current packet
                if let Some(mut builder) = builder_storage.take() {
                    if pad_datagram {
                        builder.pad_to(MIN_INITIAL_SIZE);
                    }

                    if num_datagrams > 1 || pad_datagram_to_mtu {
                        // If too many padding bytes would be required to continue the GSO batch
                        // after this packet, end the GSO batch here. Ensures that fixed-size frames
                        // with heterogeneous sizes (e.g. application datagrams) won't inadvertently
                        // waste large amounts of bandwidth. The exact threshold is a bit arbitrary
                        // and might benefit from further tuning, though there's no universally
                        // optimal value.
                        //
                        // Additionally, if this datagram is a loss probe and `segment_size` is
                        // larger than `INITIAL_MTU`, then padding it to `segment_size` to continue
                        // the GSO batch would risk failure to recover from a reduction in path
                        // MTU. Loss probes are the only packets for which we might grow
                        // `buf_capacity` by less than `segment_size`.
                        //
                        // This is a performance optimization to avoid sending a tiny second packet
                        // padded nearly full of zeros, or to avoid issues if the path MTU might have shrunk.
                        const MAX_PADDING: usize = 16;
                        let packet_len_unpadded = cmp::max(builder.min_size, buf.len())
                            - datagram_start
                            + builder.tag_len;
                        if (packet_len_unpadded + MAX_PADDING < segment_size
                            && !pad_datagram_to_mtu)
                            || datagram_start + segment_size > buf_capacity
                        {
                            trace!(
                                "GSO truncated by demand for {} padding bytes or loss probe",
                                segment_size - packet_len_unpadded
                            );
                            builder_storage = Some(builder);
                            break;
                        }

                        // Pad the current datagram to GSO segment size so it can be included in the
                        // GSO batch.
                        builder.pad_to(segment_size as u16);
                    }

                    builder.finish_and_track(now, self, std::mem::take(&mut sent_frames), buf);

                    if num_datagrams == 1 {
                        // Set the segment size for this GSO batch to the size of the first UDP
                        // datagram in the batch. Larger data that cannot be fragmented
                        // (e.g. application datagrams) will be included in a future batch. When
                        // sending large enough volumes of data for GSO to be useful, we expect
                        // packet sizes to usually be consistent, e.g. populated by max-size STREAM
                        // frames or uniformly sized datagrams.
                        segment_size = buf.len();
                        // Clip the unused capacity out of the buffer so future packets don't
                        // overrun
                        buf_capacity = buf.len();

                        // Check whether the data we planned to send will fit in the reduced segment
                        // size. If not, bail out and leave it for the next GSO batch so we don't
                        // end up trying to send an empty packet. We can't easily compute the right
                        // segment size before the original call to `epoch_can_send`, because at
                        // that time we haven't determined whether we're going to coalesce with the
                        // first datagram or potentially pad it to `MIN_INITIAL_SIZE`.
                        if epoch == Epoch::Data {
                            let frame_space_1rtt = segment_size
                                .saturating_sub(self.predict_1rtt_overhead(Some((pn, path_id))));
                            if self
                                .space_can_send(epoch, path_id, frame_space_1rtt, is_backup)
                                .is_empty()
                            {
                                break;
                            }
                        }
                    }
                }

                // Allocate space for another datagram
                let next_datagram_size_limit =
                    match self.spaces[epoch].pns(path_id).unwrap().loss_probes {
                        0 => segment_size,
                        _ => {
                            self.spaces[epoch].pns_mut(path_id).unwrap().loss_probes -= 1;
                            // Clamp the datagram to at most the minimum MTU to ensure that loss probes
                            // can get through and enable recovery even if the path MTU has shrank
                            // unexpectedly.
                            std::cmp::min(segment_size, usize::from(INITIAL_MTU))
                        }
                    };
                buf_capacity += next_datagram_size_limit;
                if buf.capacity() < buf_capacity {
                    // We reserve the maximum space for sending `max_datagrams` upfront
                    // to avoid any reallocations if more datagrams have to be appended later on.
                    // Benchmarks have shown shown a 5-10% throughput improvement
                    // compared to continuously resizing the datagram buffer.
                    // While this will lead to over-allocation for small transmits
                    // (e.g. purely containing ACKs), modern memory allocators
                    // (e.g. mimalloc and jemalloc) will pool certain allocation sizes
                    // and therefore this is still rather efficient.
                    buf.reserve(max_datagrams * segment_size);
                }
                num_datagrams += 1;
                coalesce = true;
                pad_datagram = false;
                datagram_start = buf.len();

                debug_assert_eq!(
                    datagram_start % segment_size,
                    0,
                    "datagrams in a GSO batch must be aligned to the segment size"
                );
            } else {
                // We can append/coalesce the next packet into the current
                // datagram.
                // Finish current packet without adding extra padding
                if let Some(builder) = builder_storage.take() {
                    builder.finish_and_track(now, self, std::mem::take(&mut sent_frames), buf);
                }
            } // end of datagram handling

            debug_assert!(buf_capacity - buf.len() >= MIN_PACKET_SPACE);

            //
            // From here on, we've determined that a packet will definitely be sent.
            //

            if self.spaces[Epoch::Initial].crypto.is_some()
                && epoch == Epoch::Handshake
                && self.side.is_client()
            {
                // A client stops both sending and processing Initial packets when it
                // sends its first Handshake packet.
                self.discard_spaces(now, Epoch::Initial, path_id);
            }
            if let Some(ref mut prev) = self.prev_crypto {
                prev.update_unacked = false;
            }

            debug_assert!(
                builder_storage.is_none() && sent_frames.is_empty(&self.streams),
                "Previous packet must have been finished"
            );

            let builder = builder_storage.insert(PacketBuilder::new(
                now,
                epoch,
                path_id,
                rem_cid,
                buf,
                buf_capacity,
                datagram_start,
                ack_eliciting,
                self,
            )?);
            // Coalescing is not allowed after a short-header packet (1-RTT) in the same datagram.
            coalesce = coalesce && !builder.short_header;

            // https://tools.ietf.org/html/draft-ietf-quic-transport-34#section-14.1
            pad_datagram |= epoch == Epoch::Initial && (self.side.is_client() || ack_eliciting);

            if close {
                trace!("sending CONNECTION_CLOSE");
                // Encode ACKs before the ConnectionClose message, to give the receiver
                // a better approximate on what data has been processed. This is
                // especially important with ack delay, since the peer might not
                // have gotten any other ACK for the data earlier on.
                if !self.spaces[epoch]
                    .pns(path_id)
                    .unwrap()
                    .pending_acks
                    .ranges()
                    .is_empty()
                {
                    self.populate_acks(
                        now,
                        path_id,
                        &mut SentFrames::default(),
                        epoch,
                        #[cfg(feature = "recv-ts")]
                        builder.short_header,
                        buf,
                    );
                }

                // Since there only 64 ACK frames there will always be enough space
                // to encode the ConnectionClose frame too. However we still have the
                // check here to prevent crashes if something changes.
                debug_assert!(
                    buf.len() + ConnectionClose::SIZE_BOUND < builder.max_size,
                    "ACKs should leave space for ConnectionClose"
                );
                if buf.len() + ConnectionClose::SIZE_BOUND < builder.max_size {
                    let max_frame_size = builder.max_size - buf.len();
                    match self.state {
                        State::Closed(state::Closed { ref reason }) => {
                            if epoch == Epoch::Data || reason.is_transport_layer() {
                                reason.encode(buf, max_frame_size)
                            } else {
                                // If the reason is an application error but we are in Initial or Handshake epoch (which cannot carry application-layer frames), we encode a generic
                                // CONNECTION_CLOSE frame with APPLICATION_ERROR error code and no reason.
                                ConnectionClose {
                                    error_code: TransportErrorCode::APPLICATION_ERROR,
                                    frame_type: None,
                                    reason: Bytes::new(),
                                }
                                .encode(buf, max_frame_size)
                            }
                        }
                        State::Draining => ConnectionClose {
                            error_code: TransportErrorCode::NO_ERROR,
                            frame_type: None,
                            reason: Bytes::new(),
                        }
                        .encode(buf, max_frame_size),
                        _ => unreachable!(
                            "tried to make a close packet when the connection wasn't closed"
                        ),
                    }
                }
                if epoch == self.highest_epoch {
                    // Don't send another close packet
                    self.close = false;
                    // `CONNECTION_CLOSE` is the final packet
                    break;
                } else {
                    // Send a close frame in every possible space for robustness, per RFC9000
                    // "Immediate Close during the Handshake". Don't bother trying to send anything
                    // else.
                    epoch_idx += 1;
                    continue;
                }
            }

            // Send an off-path PATH_RESPONSE. Prioritized over on-path data to ensure that path
            // validation can occur while the link is saturated.
            if epoch == Epoch::Data && num_datagrams == 1 {
                let path_data = self.path_data_mut(path_id);
                let local = path_data.addresses.local;
                if let Some((token, remote)) = path_data
                    .path_responses
                    .pop_off_path(path_data.addresses.remote)
                {
                    // `unwrap` guaranteed to succeed because `builder_storage` was populated just
                    // above.
                    let mut builder = builder_storage.take().unwrap();
                    trace!("PATH_RESPONSE {:08x} (off-path)", token);
                    buf.write(FrameType::PATH_RESPONSE);
                    buf.write(token);
                    self.stats.frame_tx.path_response += 1;
                    builder.pad_to(MIN_INITIAL_SIZE);
                    builder.finish_and_track(
                        now,
                        self,
                        SentFrames {
                            non_retransmits: true,
                            ..SentFrames::default()
                        },
                        buf,
                    );
                    self.stats.udp_tx.on_sent(1, buf.len());
                    return Some(Transmit {
                        destination: remote,
                        size: buf.len(),
                        dscp: self.dscp,
                        ecn: None,
                        segment_size: None,
                        source: local, // TODO: check if coherent
                        path_id,
                    });
                }
            }

            let sent = self.populate_packet(
                now,
                epoch,
                path_id,
                is_backup,
                buf,
                builder.max_size,
                builder.exact_number,
                #[cfg(feature = "recv-ts")]
                builder.short_header,
            );

            only_sent_ack = only_sent_ack && sent.is_ack_only(&self.streams);
            // ACK-only packets should only be sent when explicitly allowed. If we write them due to
            // any other reason, there is a bug which leads to one component announcing write
            // readiness while not writing any data. This degrades performance. The condition is
            // only checked if the full MTU is available and when potentially large fixed-size
            // frames aren't queued, so that lack of space in the datagram isn't the reason for just
            // writing ACKs.
            debug_assert!(
                !(sent.is_ack_only(&self.streams)
                    && !can_send.acks
                    && can_send.other
                    && can_send.path_exclusive
                    && (buf_capacity - builder.datagram_start)
                        == self.paths.get(&path_id).unwrap().data.current_mtu() as usize
                    && self.datagrams.outgoing.is_empty()),
                "SendableFrames was {can_send:?}, but only ACKs have been written"
            );
            pad_datagram |= sent.requires_padding;

            if sent.largest_acked.is_some() {
                self.spaces[epoch]
                    .pns_mut(path_id)
                    .unwrap()
                    .pending_acks
                    .acks_sent();
                self.timers.stop(Timer::MaxAckDelay(path_id));
            }

            // Keep information about the packet around until it gets finalized
            sent_frames = sent;

            // Don't increment epoch_idx.
            // We stay in the current epoch and check if there is more data to send.
        } // End of epochs loop

        // Finish the last packet
        if let Some(mut builder) = builder_storage {
            if pad_datagram {
                builder.pad_to(MIN_INITIAL_SIZE);
            }

            // If this datagram is a loss probe and `segment_size` is larger than `INITIAL_MTU`,
            // then padding it to `segment_size` would risk failure to recover from a reduction in
            // path MTU.
            // Loss probes are the only packets for which we might grow `buf_capacity`
            // by less than `segment_size`.
            if pad_datagram_to_mtu && buf_capacity >= datagram_start + segment_size {
                builder.pad_to(segment_size as u16);
            }

            let last_packet_number = builder.exact_number;
            builder.finish_and_track(now, self, sent_frames, buf);
            // safe as we ensured it above
            let path_data = &mut self.paths.get_mut(&path_id).unwrap().data;
            path_data
                .congestion
                .on_sent(now, buf.len() as u64, last_packet_number);

            self.config.qlog_sink.emit_recovery_metrics(
                path_data.pto_count,
                path_data,
                now,
                self.orig_rem_cid,
            );
        }

        // Nothing to send
        // TODO: consider non ack_eliciting packet as app_limited
        // TODO(@bastienvty): be careful if pacing done in app
        if (only_sent_ack || buf.is_empty()) && !congestion_blocked {
            if let Some(pns) = self.spaces[Epoch::Data].pns(path_id) {
                if let Some(number) = pns.largest_acked_packet {
                    self.path_data_mut(path_id)
                        .rate_sampler
                        .on_app_limited(number);
                }
            }
        }

        // Send MTU probe if necessary
        if buf.is_empty() && self.state.is_established() {
            let epoch = Epoch::Data;
            let Some(pns) = self.spaces[epoch].pns(path_id) else {
                return None;
            };

            let next_pn = pns.peek();
            let probe_size = self
                .path_data_mut(path_id)
                .mtud
                .poll_transmit(now, next_pn)?;

            let buf_capacity = probe_size as usize;
            buf.reserve(buf_capacity);

            let mut builder = PacketBuilder::new(
                now,
                epoch,
                path_id,
                rem_cid,
                buf,
                buf_capacity,
                0,
                true,
                self,
            )?;

            // We implement MTU probes as ping packets padded up to the probe size
            trace!("PING");
            buf.write(FrameType::PING);
            self.stats.frame_tx.ping += 1;

            // If supported by the peer, we want no delays to the probe's ACK
            if self.peer_supports_ack_frequency() {
                trace!("IMMEDIATE_ACK");
                buf.write(FrameType::IMMEDIATE_ACK);
                self.stats.frame_tx.immediate_ack += 1;
            }

            builder.pad_to(probe_size);
            let sent_frames = SentFrames {
                non_retransmits: true,
                ..Default::default()
            };
            builder.finish_and_track(now, self, sent_frames, buf);

            self.stats
                .paths
                .entry(path_id)
                .or_default()
                .sent_plpmtud_probes += 1;
            num_datagrams = 1;

            trace!(?probe_size, "writing MTUD probe");
        }

        if buf.is_empty() {
            return None;
        }

        trace!("sending {} bytes in {} datagrams", buf.len(), num_datagrams);
        self.stats.udp_tx.on_sent(num_datagrams as u64, buf.len());
        let dscp = self.dscp;

        let path_data = self.path_data_mut(path_id);
        path_data.total_sent = path_data.total_sent.saturating_add(buf.len() as u64);

        Some(Transmit {
            destination: path_data.addresses.remote,
            size: buf.len(),
            dscp,
            ecn: path_data.sending_ecn.then_some(EcnCodepoint::Ect0),
            segment_size: match num_datagrams {
                1 => None,
                _ => Some(segment_size),
            },
            source: path_data.addresses.local,
            path_id,
        })
    }

    /// Send PATH_CHALLENGE for a previous path if necessary
    fn send_path_challenge(
        &mut self,
        now: Instant,
        path_id: PathId,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        let (prev_cid, prev_path) = self.paths.get_mut(&path_id)?.prev.as_mut()?;
        if !prev_path.challenge_pending {
            return None;
        }
        prev_path.challenge_pending = false;
        let token = prev_path
            .challenge
            .expect("previous path challenge pending without token");
        let destination = prev_path.addresses.remote;
        let source = prev_path.addresses.local;
        debug_assert_eq!(
            self.highest_epoch,
            Epoch::Data,
            "PATH_CHALLENGE queued without 1-RTT keys"
        );
        buf.reserve(MIN_INITIAL_SIZE as usize);

        let buf_capacity = buf.capacity();

        // Use the previous CID to avoid linking the new path with the previous path. We
        // don't bother accounting for possible retirement of that prev_cid because this is
        // sent once, immediately after migration, when the CID is known to be valid. Even
        // if a post-migration packet caused the CID to be retired, it's fair to pretend
        // this is sent first.
        let mut builder = PacketBuilder::new(
            now,
            Epoch::Data,
            path_id,
            *prev_cid,
            buf,
            buf_capacity,
            0,
            false,
            self,
        )?;
        trace!("validating previous path with PATH_CHALLENGE {:08x}", token);
        buf.write(FrameType::PATH_CHALLENGE);
        buf.write(token);
        self.stats.frame_tx.path_challenge += 1;

        // An endpoint MUST expand datagrams that contain a PATH_CHALLENGE frame
        // to at least the smallest allowed maximum datagram size of 1200 bytes,
        // unless the anti-amplification limit for the path does not permit
        // sending a datagram of this size
        builder.pad_to(MIN_INITIAL_SIZE);

        builder.finish(self, now, buf);
        self.stats.udp_tx.on_sent(1, buf.len());

        Some(Transmit {
            destination,
            size: buf.len(),
            dscp: self.dscp,
            ecn: None,
            segment_size: None,
            source,
            path_id,
        })
    }

    /// Indicate what types of frames are ready to send for the given epoch
    fn space_can_send(
        &self,
        epoch: Epoch,
        path_id: PathId,
        frame_space_1rtt: usize,
        is_backup: bool,
    ) -> SendableFrames {
        if self.spaces[epoch].crypto.is_none()
            && (epoch != Epoch::Data || self.zero_rtt_crypto.is_none() || self.side.is_server())
        {
            // No keys available for this epoch
            return SendableFrames::empty();
        }
        let mut can_send = self.spaces[epoch].can_send(path_id, &self.streams, is_backup);
        if epoch == Epoch::Data {
            can_send |= self.can_send_1rtt(path_id, frame_space_1rtt, is_backup);
        }

        can_send
    }

    /// Process `ConnectionEvent`s generated by the associated `Endpoint`
    ///
    /// Will execute protocol logic upon receipt of a connection event, in turn preparing signals
    /// (including application `Event`s, `EndpointEvent`s and outgoing datagrams) that should be
    /// extracted through the relevant methods.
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
                if let Some(known_remote) =
                    self.paths.get(&path_id).map(|p| p.data.addresses.remote)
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
                    .path(path_id)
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
                    return; // Should never happen
                }

                if let Some(data) = remaining {
                    self.stats.udp_rx.bytes += data.len() as u64;
                    self.handle_coalesced(now, addresses.remote, path_id, ecn, data);
                }

                // safe because path exists if we are here
                let path = &mut self.paths.get_mut(&path_id).unwrap().data;
                self.config.qlog_sink.emit_recovery_metrics(
                    path.pto_count,
                    path,
                    now,
                    self.orig_rem_cid,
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

                    // Get cid_len and cid_lifetime from an existing CidState
                    // There should always be at least one
                    let (cid_len, cid_lifetime) = {
                        let existing_state = self
                            .local_cid_states
                            .values()
                            .next()
                            .expect("local_cid_state should always have at least one entry");
                        (existing_state.cid_len(), existing_state.cid_lifetime())
                    };

                    let cid_state = self.local_cid_states.entry(path_id).or_insert_with(|| {
                        CidState::new(
                            cid_len,
                            cid_lifetime,
                            now,
                            0, // No CIDs issued yet for this new path
                        )
                    });
                    cid_state.new_cids(&ids, now);

                    path_id
                } else {
                    // Handle case where ids is empty (should never happen)
                    warn!("Handle NewIdentifiers with empty ids");
                    PathId::INITIAL
                };

                ids.into_iter().rev().for_each(|frame| {
                    self.spaces[Epoch::Data].pending.new_cids.push(frame);
                });
                // Update Timer::PushNewCid
                if self
                    .timers
                    .get(Timer::PushNewCid(path_id))
                    .map_or(true, |x| x <= now)
                {
                    self.reset_cid_retirement(path_id);
                }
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
    pub fn handle_timeout(&mut self, now: Instant) {
        // Process expired timers
        while let Some(expired_timer) = self
            .timers
            .into_iter()
            .find_map(|(&timer, &time)| (time <= now).then_some(timer))
        {
            self.timers.stop(expired_timer);
            trace!(timer = ?expired_timer, "timeout");
            match expired_timer {
                Timer::Close => {
                    self.state = State::Drained;
                    self.endpoint_events.push_back(EndpointEventInner::Drained);
                }
                Timer::Idle => {
                    self.kill(ConnectionError::TimedOut);
                }
                Timer::KeepAlive => {
                    let path_id = self.paths.keys().next().copied().unwrap_or(PathId::INITIAL);
                    trace!("sending keep-alive on path {}", path_id);
                    self.ping_on_path(path_id);
                }
                Timer::LossDetection(path_id) => {
                    self.on_loss_detection_timeout(now, path_id);

                    if let Some(path) = self.paths.get_mut(&path_id) {
                        self.config.qlog_sink.emit_recovery_metrics(
                            path.data.pto_count,
                            &mut path.data,
                            now,
                            self.orig_rem_cid,
                        );
                    }
                }
                Timer::KeyDiscard => {
                    self.zero_rtt_crypto = None;
                    self.prev_crypto = None;
                }
                Timer::PathValidation(path_id) => {
                    let Some(path) = self.paths.get_mut(&path_id) else {
                        continue;
                    };
                    debug!("path validation failed");
                    if let Some((_, prev)) = path.prev.take() {
                        path.data = prev;
                    } else {
                        self.events.push_back(Event::Path(PathEvent::LocallyClosed {
                            id: path_id,
                            error: PathError::ValidationFailed,
                        }));
                    }
                    path.data.challenge = None;
                    path.data.challenge_pending = false;
                    if path_id != PathId::INITIAL {
                        let _ = self.close_path_inner(
                            now,
                            path_id,
                            TransportErrorCode::PATH_UNSTABLE_OR_POOR,
                        );
                    }
                }
                Timer::Pacing => trace!("pacing timer expired"),
                Timer::PushNewCid(path_id) => {
                    // Update `retire_prior_to` field in NEW_CONNECTION_ID frame
                    if let Some(cid_state) = self.local_cid_states.get_mut(&path_id) {
                        let num_new_cid = cid_state.on_cid_timeout().into();
                        if !self.state.is_closed() {
                            trace!(
                                "push a new cid to peer for path ID {} RETIRE_PRIOR_TO field {}",
                                path_id,
                                cid_state.retire_prior_to()
                            );
                            self.endpoint_events
                                .push_back(EndpointEventInner::NeedIdentifiers(
                                    now,
                                    path_id,
                                    num_new_cid,
                                ));
                        }
                    } else {
                        warn!("no CidState for path ID {}", path_id);
                    }
                }
                Timer::MaxAckDelay(path_id) => {
                    trace!("max ack delay reached on path {path_id}");
                    // This timer is only armed in the Data space
                    self.spaces[Epoch::Data]
                        .ensure_pns(self.highest_epoch, path_id, &mut self.rng)
                        .pending_acks
                        .on_max_ack_delay_timeout()
                }
                Timer::BlackHoleDetection(path_id) => {
                    if let Some(path) = self.paths.get_mut(&path_id) {
                        if path.data.mtud.confirm_black_hole(now) {
                            path.data
                                .congestion
                                .on_mtu_update(path.data.mtud.current_mtu());
                            if let Some(max_datagram_size) =
                                self.datagrams().max_size(Some(path_id))
                            {
                                self.datagrams.drop_oversized(max_datagram_size);
                            }
                            self.stats
                                .paths
                                .get_mut(&path_id)
                                .unwrap() // safe: we just created the entry above
                                .black_holes_detected += 1;
                        }
                    }
                }
                Timer::PathAbandon(path_id) => {
                    trace!("Path Id {path_id} abandoned");
                    self.drop_path_state(path_id, now);
                }
                Timer::PathNotAbandon(path_id) => {
                    trace!(
                        "Path ID {path_id} did not receive the required PATH_ABANDON frame to confirm the closure"
                    );
                    let reason = Close::Connection(frame::ConnectionClose {
                        error_code: TransportErrorCode::PROTOCOL_VIOLATION,
                        frame_type: Some(FrameType::PATH_ABANDON),
                        reason: Bytes::from_static(b"peer never confirmed path abandonment"),
                    });
                    self.close_inner(now, reason.clone());
                    self.error = Some(reason.into());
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
        self.close_inner(
            now,
            Close::Application(ApplicationClose { error_code, reason }),
        )
    }

    fn close_inner(&mut self, now: Instant, reason: Close) {
        let was_closed = self.state.is_closed();
        if !was_closed {
            self.close_common();
            self.set_close_timer(now);
            self.close = true;
            self.state = State::Closed(state::Closed { reason });
        }
    }

    /// Control datagrams
    pub fn datagrams(&mut self) -> Datagrams<'_> {
        Datagrams { conn: self }
    }

    /// Returns connection statistics
    pub fn stats(&mut self) -> ConnectionStats {
        for (path_id, path) in self.paths.iter() {
            let stat = self.stats.paths.entry(*path_id).or_default();
            stat.rtt = path.data.rtt.get();
            stat.congested = path.data.congested;
            stat.cwnd = path.data.congestion.window();
            stat.current_mtu = path.data.mtud.current_mtu();

            let rs = &path.data.rate_sampler;
            stat.delivery_stats = DeliveryRateStats {
                rate: rs.delivery_rate(),
                app_limited: rs.is_app_limited(),
                total_delivered: rs.total_delivered(),
                total_lost: rs.total_lost(),
                round_delivered: rs.round_delivered(),
                round_lost: rs.round_lost(),
                tx_in_flight: rs.tx_in_flight(),
            }
        }

        self.stats.queued_datagrams = self.datagrams.outgoing.len();
        self.stats.queued_datagrams_bytes = self.datagrams.outgoing_total;

        (self.stats.queued_streams, self.stats.queued_streams_bytes) =
            self.streams.queued_streams_stats();

        self.stats.clone()
    }

    /// Ping the remote endpoint through path 0
    ///
    /// Causes an ACK-eliciting packet to be transmitted.
    pub fn ping(&mut self) {
        self.ping_on_path(PathId::INITIAL);
    }

    /// Ping the remote endpoint through a specific path
    pub fn ping_on_path(&mut self, path_id: PathId) {
        if let Some(space) = self.spaces[self.highest_epoch].pns_mut(path_id) {
            space.ping_pending.insert(path_id);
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
        if self.prev_crypto.is_some() {
            // We already just updated, or are currently updating, the keys. Concurrent key updates
            // are illegal.
            debug!("ignoring redundant forced key update");
            return;
        }
        self.update_keys(None, false);
    }

    // Compatibility wrapper for quinn < 0.11.7. Remove for 0.12.
    #[doc(hidden)]
    #[deprecated]
    pub fn initiate_key_update(&mut self) {
        self.force_key_update();
    }

    /// Get a session reference
    pub fn crypto_session(&self) -> &dyn crypto::Session {
        &*self.crypto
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
        self.accepted_0rtt
    }

    /// Whether 0-RTT is/was possible during the handshake
    pub fn has_0rtt(&self) -> bool {
        self.zero_rtt_enabled
    }

    /// Whether there are any pending retransmits
    pub fn has_pending_retransmits(&self) -> bool {
        !self.spaces[Epoch::Data].pending.is_empty(&self.streams)
    }

    /// Look up whether we're the client or server of this Connection
    pub fn side(&self) -> Side {
        self.side.side()
    }

    /// Check if multipath extension is enabled for this connection
    ///
    /// Returns `true` if BOTH local and peer endpoints have advertised support for multipath QUIC
    /// by including the `initial_max_path_id` transport parameter
    pub fn multipath_enabled(&self) -> bool {
        self.config.multipath_enabled() && self.peer_params.multipath_enabled()
    }

    /// Get the maximum path ID if multipath is enabled
    ///
    /// Returns `Some(PathId)` if multipath is enabled, `None` otherwise.
    /// The returned value is the minimum of local and peer max path IDs.
    pub fn negotiated_max_path_id(&self) -> Option<PathId> {
        self.multipath_enabled()
            .then(|| self.local_max_path_id.min(self.rem_max_path_id))
    }

    /// The remote socket address for a path, or the first available path if none specified
    ///
    /// If `path_id` is `None`, returns the remote address of the first available path.
    /// If `path_id` is `Some` but the path doesn't exist, returns [`Err`]`(`[`PathError::NotFound`]`)`.
    pub fn remote_address(&self, path_id: Option<PathId>) -> Result<SocketAddr, PathError> {
        match path_id {
            Some(path) => self
                .paths
                .get(&path)
                .map(|p| p.data.addresses.remote)
                .ok_or(PathError::NotFound),
            None => Ok(self.paths.values().next().unwrap().data.addresses.remote),
        }
    }

    /// The local socket address for a path, or the first available path if none specified
    ///
    /// If `path_id` is `None`, returns the local address of the first available path.
    /// If `path_id` is `Some` but the path doesn't exist, returns [`Err`]`(`[`PathError::NotFound`]`).
    pub fn local_address(&self, path_id: Option<PathId>) -> Result<SocketAddr, PathError> {
        match path_id {
            Some(id) => self
                .paths
                .get(&id)
                .map(|p| p.data.addresses.local)
                .ok_or(PathError::NotFound),
            // Safe, there is always at least one path
            None => Ok(self.paths.values().next().unwrap().data.addresses.local),
        }
    }

    /// Current best estimate of this connection's latency (round-trip-time)
    ///
    /// If `path_id` is `Some` but the path doesn't exist, returns [`Err`]`(`[`PathError::NotFound`]`)`.
    /// If `path_id` is `None`, returns the minimum RTT among all available paths.
    pub fn rtt(&self, path_id: Option<PathId>) -> Result<Duration, PathError> {
        match path_id {
            Some(id) => self
                .paths
                .get(&id)
                .map(|p| p.data.rtt.get())
                .ok_or(PathError::NotFound),
            None => Ok(self
                .paths
                .values()
                .map(|p| p.data.rtt.get())
                .min()
                .unwrap_or_default()),
        }
    }

    /// Current state of this connection's congestion controller, for debugging purposes
    ///
    /// If `path_id` is `Some` but the path doesn't exist, returns [`Err`]`(`[`PathError::NotFound`]`)`.
    /// If `path_id` is `None`, returns the congestion state of the first available path.
    pub fn congestion_state(&self, path_id: Option<PathId>) -> Result<&dyn Controller, PathError> {
        match path_id {
            Some(id) => self
                .paths
                .get(&id)
                .map(|p| p.data.congestion.as_ref())
                .ok_or(PathError::NotFound),
            None => Ok(self.paths.values().next().unwrap().data.congestion.as_ref()),
        }
    }

    /// Resets path-specific settings.
    ///
    /// This will force-reset several subsystems related to a specific network path.
    /// Currently this is the congestion controller, round-trip estimator, and the MTU
    /// discovery.
    ///
    /// This is useful when it is known the underlying network path has changed and the old
    /// state of these subsystems is no longer valid or optimal. In this case it might be
    /// faster or reduce loss to settle on optimal values by restarting from the initial
    /// configuration in the [`TransportConfig`].
    pub fn path_changed(&mut self, now: Instant, path_id: PathId) {
        if let Some(path) = self.paths.get_mut(&path_id) {
            path.data.reset(now, &self.config, path_id);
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
        let pending = &mut self.spaces[Epoch::Data].pending;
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
            self.spaces[Epoch::Data].pending.max_data = true;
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
    pub fn set_max_path_id(&mut self, now: Instant, path_id: PathId) {
        if self.multipath_enabled() && path_id > self.local_max_path_id {
            let old_max = self.local_max_path_id.0;
            self.local_max_path_id = path_id;
            self.spaces[Epoch::Data].pending.max_path_id = true;
            self.issue_first_path_cids(
                now,
                PathId(old_max + 1),
                self.negotiated_max_path_id().unwrap(), // safe: multipath is enabled
            );
        }
    }

    fn on_ack_received(
        &mut self,
        now: Instant,
        epoch: Epoch,
        ack: Ack,
    ) -> Result<(), TransportError> {
        // TODO(@bastienvty): What if path ID 0 is abandoned?
        let path_id = ack.path_id.unwrap_or_default();
        // One `ensure_pns` call is enough, because the PNS is guaranteed to exist
        if ack.largest
            >= self.spaces[epoch]
                .ensure_pns(epoch, path_id, &mut self.rng)
                .next_packet_number
        {
            return Err(TransportError::PROTOCOL_VIOLATION("unsent packet acked"));
        }
        let new_largest = {
            let pns = self.spaces[epoch].pns_mut(path_id).unwrap();
            if pns.largest_acked_packet.map_or(true, |pn| ack.largest > pn) {
                pns.largest_acked_packet = Some(ack.largest);
                if let Some(info) = pns.sent_packets.get(&ack.largest) {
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
        let mut newly_acked = ArrayRangeSet::new();
        for range in ack.iter() {
            self.spaces[epoch]
                .pns(path_id)
                .unwrap()
                .check_ack(range.clone())?;
            for (&pn, _) in self.spaces[epoch]
                .pns(path_id)
                .unwrap()
                .sent_packets
                .range(range)
            {
                newly_acked.insert_one(pn);
            }
        }

        if newly_acked.is_empty() {
            return Ok(());
        }

        let ack_delay = if epoch != Epoch::Data {
            Duration::from_micros(0)
        } else {
            cmp::min(
                self.ack_frequency.peer_max_ack_delay,
                Duration::from_micros(ack.delay << self.peer_params.ack_delay_exponent.0),
            )
        };

        let mut ack_eliciting_acked = false;
        #[cfg(feature = "recv-ts")]
        let mut timestamps = ack.timestamps().collect::<Vec<_>>().into_iter().rev();
        #[cfg(feature = "recv-ts")]
        let mut next_ts = timestamps.next();

        for packet in newly_acked.elts() {
            if let Some(info) = self.spaces[epoch].pns_mut(path_id).unwrap().take(packet) {
                if let Some(acked) = info.largest_acked {
                    // Assume ACKs for all packets below the largest acknowledged in `packet` have
                    // been received. This can cause the peer to spuriously retransmit if some of
                    // our earlier ACKs were lost, but allows for simpler state tracking. See
                    // discussion at
                    // https://www.rfc-editor.org/rfc/rfc9000.html#name-limiting-ranges-by-tracking
                    self.spaces[epoch]
                        .pns_mut(path_id)
                        .unwrap()
                        .pending_acks
                        .subtract_below(acked);
                }
                ack_eliciting_acked |= info.ack_eliciting;

                let path_data = self.path_data_mut(path_id);
                // Notify MTU discovery that a packet was acked, because it might be an MTU probe
                let mtu_updated = path_data.mtud.on_acked(epoch, packet, info.size);
                if mtu_updated {
                    path_data
                        .congestion
                        .on_mtu_update(path_data.mtud.current_mtu());
                }
                self.sync_black_hole_timer(path_id);

                // Notify ack frequency that a packet was acked, because it might contain an ACK_FREQUENCY frame
                self.ack_frequency.on_acked(packet);

                self.path_data_mut(path_id)
                    .rate_sampler
                    .update(now, packet, &info);

                #[cfg(feature = "recv-ts")]
                // skip timestamps that are not for newly acked packet
                let recv_ts = loop {
                    let Some((pn, ts)) = &next_ts else {
                        break None;
                    };
                    if epoch != Epoch::Data {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "timestamps in ack are only allowed in data space",
                        ));
                    }
                    if *pn == packet {
                        break Some(
                            *ts << self.peer_params.receive_timestamps_exponent.into_inner(),
                        );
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
        }

        let largest_acked = self.spaces[epoch]
            .pns(path_id)
            .unwrap()
            .largest_acked_packet;
        let path_data = self.path_data_mut(path_id);
        let rtt = path_data.rtt;
        path_data.rate_sampler.generate(&rtt);

        let rtt = instant_saturating_sub(
            now,
            self.spaces[epoch]
                .pns(path_id)
                .unwrap()
                .largest_acked_packet_sent,
        );

        let app_limited = self.app_limited;
        let path_data = self.path_data_mut(path_id);
        let rs = &mut path_data.rate_sampler;
        path_data.congestion.on_end_acks_v2(
            now,
            rtt,
            ack_delay,
            app_limited || rs.is_app_limited(),
            path_data.in_flight.bytes,
            largest_acked,
            rs,
        );

        if new_largest && ack_eliciting_acked {
            let next_pn = self.spaces[epoch].pns(path_id).unwrap().next_packet_number;
            let path_data = self.path_data_mut(path_id);
            path_data.rtt.update(ack_delay, rtt);
            if path_data.first_packet_after_rtt_sample.is_none() {
                path_data.first_packet_after_rtt_sample = Some((epoch, next_pn));
            }
        }

        // Must be called before crypto/pto_count are clobbered
        self.detect_lost_packets(now, epoch, path_id, true);

        let peer_validated = self.peer_completed_address_validation(path_id);
        let path_data = self.path_data_mut(path_id);
        if peer_validated {
            path_data.pto_count = 0;
        }

        // Explicit congestion notification
        if path_data.sending_ecn {
            if let Some(ecn) = ack.ecn {
                // We only examine ECN counters from ACKs that we are certain we received in transmit
                // order, allowing us to compute an increase in ECN counts to compare against the number
                // of newly acked packets that remains well-defined in the presence of arbitrary packet
                // reordering.
                if new_largest {
                    let sent = self.spaces[epoch]
                        .pns(path_id)
                        .unwrap()
                        .largest_acked_packet_sent;
                    self.process_ecn(now, epoch, path_id, newly_acked.len() as u64, ecn, sent);
                }
            } else {
                // We always start out sending ECN, so any ack that doesn't acknowledge it disables it.
                debug!("ECN not acknowledged by peer");
                path_data.sending_ecn = false;
            }
        }

        self.set_loss_detection_timer(now, path_id);
        Ok(())
    }

    /// Process a new ECN block from an in-order ACK
    fn process_ecn(
        &mut self,
        now: Instant,
        epoch: Epoch,
        path_id: PathId,
        newly_acked: u64,
        ecn: frame::EcnCounts,
        largest_sent_time: Instant,
    ) {
        match self.spaces[epoch]
            .ensure_pns(epoch, path_id, &mut self.rng)
            .detect_ecn(newly_acked, ecn)
        {
            Err(e) => {
                debug!("halting ECN due to verification failure: {}", e);
                self.path_data_mut(path_id).sending_ecn = false;
                // Wipe out the existing value because it might be garbage and could interfere with
                // future attempts to use ECN on new paths.
                // Can unwrap it directly because of the `ensure_pns` call above
                self.spaces[epoch].pns_mut(path_id).unwrap().ecn_feedback = frame::EcnCounts::ZERO;
            }
            Ok(false) => {
                self.path_data_mut(path_id).congested = false;
            }
            Ok(true) => {
                self.stats
                    .paths
                    .entry(path_id)
                    .or_default()
                    .congestion_events += 1;
                let path_data = self.path_data_mut(path_id);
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
            .get_mut(&path_id)
            .unwrap() // safe because if we are here, the path exists for sure
            .remove_in_flight(&info);
        if info.ack_eliciting && self.path_data(path_id).challenge.is_none() {
            // Only pass ACKs to the congestion controller if we are not validating the current
            // path, so as to ignore any ACKs from older paths still coming in.
            let app_limited = self.app_limited;
            let path_data = self.path_data_mut(path_id);
            path_data.congestion.on_ack_v2(
                now,
                info.time_sent,
                info.size.into(),
                app_limited || path_data.rate_sampler.is_app_limited(),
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

    fn set_key_discard_timer(&mut self, now: Instant, epoch: Epoch) {
        let start = if self.zero_rtt_crypto.is_some() {
            now
        } else {
            self.prev_crypto
                .as_ref()
                .expect("no previous keys")
                .end_packet
                .as_ref()
                .expect("update not acknowledged yet")
                .1
        };
        // "When this specification is used, endpoints SHOULD wait for at least
        // three times the largest Probe Timeout (PTO)"
        // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-15#section-2.5-3
        self.timers
            .set(Timer::KeyDiscard, start + self.pto_max_path(epoch) * 3);
    }

    fn on_loss_detection_timeout(&mut self, now: Instant, path_id: PathId) {
        if let Some((_, epoch)) = self.loss_time_and_space(path_id) {
            // Time threshold loss Detection
            self.detect_lost_packets(now, epoch, path_id, false);
            self.set_loss_detection_timer(now, path_id);
            return;
        }

        let (_, epoch) = match self.pto_time_and_space(now, path_id) {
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
            ?epoch,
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
        let pns = self.spaces[epoch].ensure_pns(epoch, path_id, &mut self.rng);
        pns.loss_probes = pns.loss_probes.saturating_add(count);
        let path_data = self.path_data_mut(path_id);
        path_data.pto_count = path_data.pto_count.saturating_add(1);
        self.set_loss_detection_timer(now, path_id);
    }

    fn handle_lost_packets(
        &mut self,
        now: Instant,
        epoch: Epoch,
        path_id: PathId,
        lost_packets: Vec<u64>,
        lost_send_time: Instant,
        lost_mtu_probe: Option<u64>,
        size_of_lost_packets: u64,
        in_persistent_congestion: bool,
    ) {
        // OnPacketsLost
        if let Some(largest_lost) = lost_packets.last().cloned() {
            let old_bytes_in_flight = self.path_data(path_id).in_flight.bytes;
            let largest_lost_sent =
                self.spaces[epoch].pns(path_id).unwrap().sent_packets[&largest_lost].time_sent;
            let path_stats = self.stats.paths.entry(path_id).or_default();
            path_stats.lost_packets += lost_packets.len() as u64;
            path_stats.lost_bytes += size_of_lost_packets;
            trace!(
                "packets lost: {:?}, bytes lost: {}",
                lost_packets, size_of_lost_packets
            );

            for &packet in &lost_packets {
                let info = self.spaces[epoch]
                    .pns_mut(path_id)
                    .unwrap()
                    .take(packet)
                    .unwrap(); // safe: lost_packets is populated just above
                self.config.qlog_sink.emit_packet_lost(
                    packet,
                    &info,
                    lost_send_time,
                    epoch,
                    now,
                    self.orig_rem_cid,
                );
                let path_data = self.path_data_mut(path_id);
                path_data.rate_sampler.on_packet_lost(packet, &info);
                path_data.remove_in_flight(&info);
                for frame in info.stream_frames {
                    self.streams.retransmit(frame);
                }

                self.spaces[epoch].pending |= info.retransmits;
                self.path_data_mut(path_id)
                    .mtud
                    .on_non_probe_lost(packet, info.size);
            }

            let path_data = self.path_data_mut(path_id);
            path_data.mtud.black_hole_detected(now, path_data.rtt.get());
            self.sync_black_hole_timer(path_id);

            // Don't apply congestion penalty for lost ack-only packets
            let path_data = self.path_data_mut(path_id);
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
                self.stats
                    .paths
                    .entry(path_id)
                    .or_default()
                    .congestion_events += 1;
            } else {
                path_data.congested = false;
            }
        }

        // Handle a lost MTU probe
        if let Some(packet) = lost_mtu_probe {
            let info = self.spaces[Epoch::Data]
                .pns_mut(path_id)
                .unwrap()
                .take(packet)
                .unwrap(); // safe: lost_mtu_probe is omitted from lost_packets, and therefore must not have been removed yet
            self.paths
                .get_mut(&path_id)
                .expect("lost MTU probe for unknown path")
                .remove_in_flight(&info);
            self.path_data_mut(path_id).mtud.on_probe_lost();
            self.stats
                .paths
                .entry(path_id)
                .or_default()
                .lost_plpmtud_probes += 1;
        }
    }

    fn detect_lost_packets(
        &mut self,
        now: Instant,
        epoch: Epoch,
        path_id: PathId,
        due_to_ack: bool,
    ) {
        let mut lost_packets = Vec::<u64>::new();
        let mut lost_mtu_probe = None;
        let path_data = self.path_data(path_id);
        let in_flight_mtu_probe = path_data.mtud.in_flight_mtu_probe();
        let rtt = path_data.rtt.conservative();
        let first_packet_after_rtt_sample = path_data.first_packet_after_rtt_sample;
        let loss_delay = cmp::max(rtt.mul_f32(self.config.time_threshold), TIMER_GRANULARITY);

        // Packets sent before this time are deemed lost.
        let lost_send_time = now.checked_sub(loss_delay).unwrap();
        let largest_acked_packet = self.spaces[epoch]
            .ensure_pns(epoch, path_id, &mut self.rng) // Ensure the packet number space exists, can call `unwrap()` safely later
            .largest_acked_packet
            .unwrap();
        let packet_threshold = self.config.packet_threshold as u64;
        let mut size_of_lost_packets = 0u64;

        // InPersistentCongestion: Determine if all packets in the time period before the newest
        // lost packet, including the edges, are marked lost. PTO computation must always
        // include max ACK delay, i.e. operate as if in Data space (see RFC9001 §7.6.1).
        let congestion_period =
            self.pto(Epoch::Data, path_id) * self.config.persistent_congestion_threshold;
        let mut persistent_congestion_start: Option<Instant> = None;
        let mut prev_packet = None;
        let mut in_persistent_congestion = false;

        let pns = self.spaces[epoch].pns_mut(path_id).unwrap();
        pns.loss_time = None;

        for (&packet, info) in pns.sent_packets.range(0..largest_acked_packet) {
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
                                .is_some_and(|x| x < (epoch, packet)) =>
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
            epoch,
            path_id,
            lost_packets,
            lost_send_time,
            lost_mtu_probe,
            size_of_lost_packets,
            in_persistent_congestion,
        );
    }

    fn loss_time_and_space(&self, path_id: PathId) -> Option<(Instant, Epoch)> {
        Epoch::iter()
            .filter_map(|e| {
                self.spaces[e]
                    .pns(path_id)
                    .and_then(|pns| pns.loss_time)
                    .map(|t| (t, e))
            })
            .min_by_key(|&(time, _)| time)
    }

    fn pto_time_and_space(&self, now: Instant, path_id: PathId) -> Option<(Instant, Epoch)> {
        let path_data = self.path_data(path_id);
        let backoff = 2u32.pow(path_data.pto_count.min(MAX_BACKOFF_EXPONENT));
        let mut duration: Duration = path_data.rtt.pto_base() * backoff;

        if path_data.in_flight.ack_eliciting == 0 {
            debug_assert!(!self.peer_completed_address_validation(path_id));
            let epoch = match self.highest_epoch {
                Epoch::Handshake => Epoch::Handshake,
                _ => Epoch::Initial,
            };
            return Some((now + duration, epoch));
        }

        let mut result = None;
        for epoch in Epoch::iter() {
            let Some(pns) = self.spaces[epoch].pns(path_id) else {
                continue;
            };
            if !pns.has_in_flight() {
                continue;
            }
            if epoch == Epoch::Data {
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
                result = Some((pto, epoch));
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
        self.spaces[Epoch::Handshake]
            .pns(PathId::INITIAL)
            .map_or(false, |pns| pns.largest_acked_packet.is_some())
            || self.spaces[Epoch::Data]
                .pns(path_id)
                .map_or(false, |pns| pns.largest_acked_packet.is_some())
            || (self.spaces[Epoch::Data].crypto.is_some()
                && self.spaces[Epoch::Handshake].crypto.is_none())
    }

    fn set_loss_detection_timer(&mut self, now: Instant, path_id: PathId) {
        if self.state.is_closed() {
            // No loss detection takes place on closed connections, and `close_common` already
            // stopped time timer. Ensure we don't restart it inadvertently, e.g. in response to a
            // reordered packet being handled by state-insensitive code.
            return;
        }

        if let Some((loss_time, _)) = self.loss_time_and_space(path_id) {
            // Time threshold loss detection.
            self.timers.set(Timer::LossDetection(path_id), loss_time);
            return;
        }

        let path_data = self.path_data(path_id);
        if path_data.anti_amplification_blocked(1) {
            // We wouldn't be able to send anything, so don't bother.
            self.timers.stop(Timer::LossDetection(path_id));
            return;
        }

        if path_data.in_flight.ack_eliciting == 0 && self.peer_completed_address_validation(path_id)
        {
            // There is nothing to detect lost, so no timer is set. However, the client needs to arm
            // the timer if the server might be blocked by the anti-amplification limit.
            self.timers.stop(Timer::LossDetection(path_id));
            return;
        }

        // Determine which PN space to arm PTO for.
        // Calculate PTO duration
        if let Some((timeout, _)) = self.pto_time_and_space(now, path_id) {
            self.timers.set(Timer::LossDetection(path_id), timeout);
        } else {
            self.timers.stop(Timer::LossDetection(path_id));
        }
    }

    /// Probe Timeout
    ///
    /// The PTO is logically the time in which you'd expect to receive an acknowledgement
    /// for a packet. So approximately RTT + max_ack_delay.
    fn pto(&self, epoch: Epoch, path_id: PathId) -> Duration {
        let max_ack_delay = match epoch {
            Epoch::Initial | Epoch::Handshake => Duration::ZERO,
            Epoch::Data => self.ack_frequency.max_ack_delay_for_pto(),
        };
        self.path_data(path_id).rtt.pto_base() + max_ack_delay
    }

    fn pto_max_path(&self, epoch: Epoch) -> Duration {
        match epoch {
            Epoch::Initial | Epoch::Handshake => Duration::ZERO,
            _ => self
                .paths
                .iter()
                .map(|(&path_id, _)| self.pto(epoch, path_id))
                .max()
                .expect("at least one path should exists"),
        }
    }

    /// Drops the path state, declaring any remaining in-flight packets as lost
    fn drop_path_state(&mut self, path_id: PathId, now: Instant) {
        if let Some(path) = self.paths.get(&path_id) {
            let lost_mtu_probe = path.data.mtud.in_flight_mtu_probe();

            let mut size_of_lost_packets = 0u64;
            let lost_packets: Vec<_> = self.spaces[Epoch::Data]
                .pns(path_id)
                .unwrap()
                .sent_packets
                .iter()
                .filter(|(&pn, _)| Some(pn) != lost_mtu_probe)
                .map(|(pn, info)| {
                    size_of_lost_packets += info.size as u64;
                    *pn
                })
                .collect();

            if !lost_packets.is_empty() {
                trace!(
                    ?path_id,
                    count = lost_packets.len(),
                    lost_bytes = size_of_lost_packets,
                    "packets lost on path abandon"
                );
                self.handle_lost_packets(
                    now,
                    Epoch::Data,
                    path_id,
                    lost_packets,
                    now, // TODO(@bastienvty): correct send time?
                    lost_mtu_probe,
                    size_of_lost_packets,
                    false,
                );
            }

            self.rem_cids.remove(&path_id);
            self.local_cid_states.remove(&path_id);
            for space in &mut self.spaces {
                space.pns.remove(&path_id);
            }
            self.timers.clear_path(path_id);

            self.endpoint_events
                .push_back(EndpointEventInner::ClosePath(path_id));

            let path_stats = self.stats.paths.remove(&path_id).unwrap_or_default();
            self.events.push_back(Event::Path(PathEvent::Abandoned {
                id: path_id,
                path_stats,
            }));
        }
        self.paths.remove(&path_id);
    }

    fn on_packet_authenticated(
        &mut self,
        now: Instant,
        epoch: Epoch,
        path_id: PathId,
        ecn: Option<EcnCodepoint>,
        packet: Option<u64>,
        spin: bool,
        is_1rtt: bool,
    ) {
        self.total_authed_packets += 1;
        self.reset_keep_alive(now);
        self.reset_idle_timeout(now, epoch);
        self.permit_idle_reset = true;
        self.receiving_ecn |= ecn.is_some();
        if let Some(x) = ecn {
            let space = self.spaces[epoch].ensure_pns(epoch, path_id, &mut self.rng);
            space.ecn_counters += x;

            if x.is_ce() {
                space.pending_acks.set_immediate_ack_required();
            }
        }

        let packet = match packet {
            Some(x) => x,
            None => return,
        };
        if self.side.is_server() {
            if self.spaces[Epoch::Initial].crypto.is_some() && epoch == Epoch::Handshake {
                // A server stops sending and processing Initial packets when it receives its first Handshake packet.
                self.discard_spaces(now, Epoch::Initial, path_id);
            }
            if self.zero_rtt_crypto.is_some() && is_1rtt {
                // Discard 0-RTT keys soon after receiving a 1-RTT packet
                self.set_key_discard_timer(now, epoch)
            }
        }

        #[cfg(feature = "recv-ts")]
        if let Some(ack_timestamp_builder) =
            self.path_data_mut(path_id).ack_timestamp_builder.as_mut()
        {
            if epoch == Epoch::Data {
                ack_timestamp_builder.on_recv(packet, now);
            }
        }

        let space = self.spaces[epoch].ensure_pns(epoch, path_id, &mut self.rng);
        space.pending_acks.insert_one(packet, now);
        if packet >= space.rx_packet {
            space.rx_packet = packet;
            // Update outgoing spin bit, inverting iff we're the client
            self.spin = self.side.is_client() ^ spin;
        }

        self.config
            .qlog_sink
            .emit_packet_received(packet, epoch, !is_1rtt, now, self.orig_rem_cid);
    }

    // TODO(@bastienvty): How to handle idle paths? Draft says that there is no idle timeout for paths
    // Need some strategy along with keep-alives on how to handle them
    // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-15#name-idle-timeout-and-keep-alive
    // Idea would be to probe a path if it is unused for a while before reusing it
    fn reset_idle_timeout(&mut self, now: Instant, epoch: Epoch) {
        let timeout = match self.idle_timeout {
            None => return,
            Some(dur) => dur,
        };
        if self.state.is_closed() {
            self.timers.stop(Timer::Idle);
            return;
        }
        let dt = cmp::max(timeout, 3 * self.pto_max_path(epoch));
        self.timers.set(Timer::Idle, now + dt);
    }

    fn reset_keep_alive(&mut self, now: Instant) {
        let interval = match self.config.keep_alive_interval {
            Some(x) if self.state.is_established() => x,
            _ => return,
        };
        self.timers.set(Timer::KeepAlive, now + interval);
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
            .local_cid_states
            .get_mut(&path_id)
            .unwrap()
            .next_timeout()
        {
            self.timers.set(Timer::PushNewCid(path_id), t);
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

        match self.state {
            State::Handshake(ref mut state) => {
                state.expected_token = packet.header.token.clone();
            }
            _ => unreachable!("first packet must be delivered in Handshake state"),
        }

        self.on_packet_authenticated(
            now,
            Epoch::Initial,
            path_id,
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
        let path = &mut self.paths.get_mut(&path_id).unwrap().data;
        self.config
            .qlog_sink
            .emit_recovery_metrics(path.pto_count, path, now, self.orig_rem_cid);

        Ok(())
    }

    fn init_0rtt(&mut self) {
        let (header, packet) = match self.crypto.early_crypto() {
            Some(x) => x,
            None => return,
        };
        if self.side.is_client() {
            match self.crypto.transport_parameters() {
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
        self.zero_rtt_enabled = true;
        self.zero_rtt_crypto = Some(ZeroRttCrypto { header, packet });
    }

    fn read_crypto(
        &mut self,
        epoch: Epoch,
        crypto: &Crypto,
        payload_len: usize,
    ) -> Result<(), TransportError> {
        let expected = if !self.state.is_handshake() {
            Epoch::Data
        } else if self.highest_epoch == Epoch::Initial {
            Epoch::Initial
        } else {
            // On the server, self.highest_space can be Data after receiving the client's first
            // flight, but we expect Handshake CRYPTO until the handshake is complete.
            Epoch::Handshake
        };
        // We can't decrypt Handshake packets when highest_space is Initial, CRYPTO frames in 0-RTT
        // packets are illegal, and we don't process 1-RTT packets until the handshake is
        // complete. Therefore, we will never see CRYPTO data from a later-than-expected space.
        debug_assert!(epoch <= expected, "received out-of-order CRYPTO data");

        let end = crypto.offset + crypto.data.len() as u64;
        if epoch < expected && end > self.spaces[epoch].crypto_stream.bytes_read() {
            warn!(
                "received new {:?} CRYPTO data when expecting {:?}",
                epoch, expected
            );
            return Err(TransportError::PROTOCOL_VIOLATION(
                "new data at unexpected encryption level",
            ));
        }

        let space = &mut self.spaces[epoch];
        let max = end.saturating_sub(space.crypto_stream.bytes_read());
        if max > self.config.crypto_buffer_size as u64 {
            return Err(TransportError::CRYPTO_BUFFER_EXCEEDED(""));
        }

        space
            .crypto_stream
            .insert(crypto.offset, crypto.data.clone(), payload_len);
        while let Some(chunk) = space.crypto_stream.read(usize::MAX, true) {
            trace!("consumed {} CRYPTO bytes", chunk.bytes.len());
            if self.crypto.read_handshake(&chunk.bytes)? {
                self.events.push_back(Event::HandshakeDataReady);
            }
        }

        Ok(())
    }

    fn write_crypto(&mut self) {
        loop {
            let epoch = self.highest_epoch;
            let mut outgoing = Vec::new();
            if let Some(crypto) = self.crypto.write_handshake(&mut outgoing) {
                match epoch {
                    Epoch::Initial => {
                        self.upgrade_crypto(Epoch::Handshake, crypto);
                    }
                    Epoch::Handshake => {
                        self.upgrade_crypto(Epoch::Data, crypto);
                    }
                    _ => unreachable!("got updated secrets during 1-RTT"),
                }
            }
            if outgoing.is_empty() {
                if epoch == self.highest_epoch {
                    break;
                } else {
                    // Keys updated, check for more data to send
                    continue;
                }
            }
            let offset = self.spaces[epoch].crypto_offset;
            let outgoing = Bytes::from(outgoing);
            if let State::Handshake(ref mut state) = self.state {
                if epoch == Epoch::Initial && offset == 0 && self.side.is_client() {
                    state.client_hello = Some(outgoing.clone());
                }
            }
            self.spaces[epoch].crypto_offset += outgoing.len() as u64;
            trace!("wrote {} {:?} CRYPTO bytes", outgoing.len(), epoch);
            self.spaces[epoch].pending.crypto.push_back(Crypto {
                offset,
                data: outgoing,
            });
        }
    }

    /// Switch to stronger cryptography during handshake
    fn upgrade_crypto(&mut self, epoch: Epoch, crypto: Keys) {
        debug_assert!(
            self.spaces[epoch].crypto.is_none(),
            "already reached epoch {epoch:?}"
        );
        trace!("{:?} keys ready", epoch);
        if epoch == Epoch::Data {
            // Precompute the first key update
            self.next_crypto = Some(
                self.crypto
                    .next_1rtt_keys()
                    .expect("handshake should be complete"),
            );
        }

        self.spaces[epoch].crypto = Some(crypto);
        debug_assert!(epoch as usize > self.highest_epoch as usize);
        self.highest_epoch = epoch;
        if epoch == Epoch::Data && self.side.is_client() {
            // Discard 0-RTT keys because 1-RTT keys are available.
            self.zero_rtt_crypto = None;
        }
    }

    fn discard_spaces(&mut self, now: Instant, epoch: Epoch, path_id: PathId) {
        debug_assert!(epoch != Epoch::Data);
        trace!("discarding {:?} keys", epoch);
        // #[cfg(feature = "recv-ts")]
        // if let Some(ack_recv_timestamp) = self.path.ack_timestamp_builder.as_mut() {
        //     ack_recv_timestamp.clear();
        //     self.path.ack_recv_timestamps.as_mut().unwrap().clear();
        // }
        if epoch == Epoch::Initial {
            // No longer needed
            if let ConnectionSide::Client { token, .. } = &mut self.side {
                *token = Bytes::new();
            }
        }
        self.spaces[epoch].crypto = None;
        let space = self.spaces[epoch].ensure_pns(epoch, path_id, &mut self.rng);
        space.time_of_last_ack_eliciting_packet = None;
        space.loss_time = None;
        let sent_packets = mem::take(&mut space.sent_packets);
        for packet in sent_packets.into_values() {
            self.paths
                .get_mut(&path_id)
                .map(|path| path.remove_in_flight(&packet));
        }
        self.set_loss_detection_timer(now, path_id)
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
        let cid_len = self
            .local_cid_states
            .values()
            .map(|cid_state| cid_state.cid_len())
            .next()
            .expect("no local CID states");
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

    fn handle_decode(
        &mut self,
        now: Instant,
        addresses: FourTuple,
        path_id: PathId,
        ecn: Option<EcnCodepoint>,
        partial_decode: PartialDecode,
    ) {
        if let Some(decoded) = packet_crypto::unprotect_header(
            partial_decode,
            &self.spaces,
            self.zero_rtt_crypto.as_ref(),
            self.stateless_reset_tokens.get(&path_id).copied(),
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
                packet.header.epoch(),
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

        let was_closed = self.state.is_closed();
        let was_drained = self.state.is_drained();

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
                let integrity_limit = self.spaces[self.highest_epoch]
                    .crypto
                    .as_ref()
                    .unwrap()
                    .packet
                    .local
                    .integrity_limit();
                if self.authentication_failures > integrity_limit {
                    Err(TransportError::AEAD_LIMIT_REACHED("integrity limit violated").into())
                } else {
                    return;
                }
            }
            Ok((packet, number)) => {
                let span = match number {
                    Some(pn) => {
                        trace_span!("recv", epoch = ?packet.header.epoch(), %path_id, pn)
                    }
                    None => trace_span!("recv", epoch = ?packet.header.epoch(), %path_id),
                };
                let _guard = span.enter();

                let is_duplicate = |n| {
                    self.spaces[packet.header.epoch()]
                        .ensure_pns(packet.header.epoch(), path_id, &mut self.rng)
                        .dedup
                        .insert(n)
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
                        if let State::Handshake(ref hs) = self.state {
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
                            self.ensure_path(path_id, local, remote, now, number);
                        }

                        if self.paths.contains_key(&path_id) {
                            self.on_packet_authenticated(
                                now,
                                packet.header.epoch(),
                                path_id,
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
            self.error = Some(conn_err.clone());
            self.state = match conn_err {
                ConnectionError::ApplicationClosed(reason) => State::closed(reason),
                ConnectionError::ConnectionClosed(reason) => State::closed(reason),
                ConnectionError::Reset
                | ConnectionError::TransportError(TransportError {
                    code: TransportErrorCode::AEAD_LIMIT_REACHED,
                    ..
                }) => State::Drained,
                ConnectionError::TimedOut => {
                    unreachable!("timeouts aren't generated by packet processing");
                }
                ConnectionError::TransportError(err) => {
                    debug!("closing connection due to transport error: {}", err);
                    State::closed(err)
                }
                ConnectionError::VersionMismatch => State::Draining,
                ConnectionError::LocallyClosed => {
                    unreachable!("LocallyClosed isn't generated by packet processing");
                }
                ConnectionError::CidsExhausted => {
                    unreachable!("CidsExhausted isn't generated by packet processing");
                }
            };
        }

        if !was_closed && self.state.is_closed() {
            self.close_common();
            if !self.state.is_drained() {
                self.set_close_timer(now);
            }
        }
        if !was_drained && self.state.is_drained() {
            self.endpoint_events.push_back(EndpointEventInner::Drained);
            // Close timer may have been started previously, e.g. if we sent a close and got a
            // stateless reset in response
            self.timers.stop(Timer::Close);
        }

        // Transmit CONNECTION_CLOSE if necessary
        if let State::Closed(_) = self.state {
            if let Some(path) = self.paths.get(&path_id) {
                self.close = remote == path.data.addresses.remote;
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
        if !self.paths.contains_key(&path_id) {
            // If we don't know about this path, we can't process the packet
            trace!(%path_id, ?number, "discarding packet for unknown path");
            return Ok(());
        }

        let state = match self.state {
            State::Established => {
                match packet.header.epoch() {
                    Epoch::Data => {
                        self.process_payload(now, addresses, path_id, number.unwrap(), packet)?
                    }
                    _ if packet.header.has_frames() => self.process_early_payload(now, packet)?,
                    _ => {
                        trace!("discarding unexpected pre-handshake packet");
                    }
                }
                return Ok(());
            }
            State::Closed(_) => {
                #[cfg(feature = "recv-ts")]
                let ack_has_timestamps = packet.header.is_1rtt()
                    && self.peer_params.max_receive_timestamps_per_ack.is_some();
                #[cfg(not(feature = "recv-ts"))]
                let ack_has_timestamps = false;

                for result in frame::Iter::new(packet.payload.freeze(), ack_has_timestamps)? {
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

                    self.stats.frame_rx.record(&frame);

                    if let Frame::Close(_) = frame {
                        trace!("draining");
                        self.state = State::Draining;
                        break;
                    }
                }
                return Ok(());
            }
            State::Draining | State::Drained => return Ok(()),
            State::Handshake(ref mut state) => state,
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
                            || !self.crypto.is_valid_retry(
                                &self.rem_cids.get(&path_id).expect("retry packet must have remote CID").active(),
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
                self.retry_src_cid = Some(rem_cid);
                self.rem_cids
                    .get_mut(&path_id)
                    .expect("retry packet must have remote CID")
                    .update_initial_cid(rem_cid);
                self.rem_handshake_cid = rem_cid;

                let space =
                    self.spaces[Epoch::Initial].ensure_pns(Epoch::Initial, path_id, &mut self.rng);
                if let Some(info) = space.take(0) {
                    self.on_packet_acked(
                        now,
                        path_id,
                        info,
                        #[cfg(feature = "recv-ts")]
                        None,
                    );
                };

                self.discard_spaces(now, Epoch::Initial, path_id); // Make sure we clean up after any retransmitted Initials
                self.spaces[Epoch::Initial] = {
                    let mut space = PacketSpace::new(now, Epoch::Initial, &mut self.rng);
                    space.crypto = Some(self.crypto.initial_keys(&rem_cid, self.side.side()));
                    space.crypto_offset = client_hello.len() as u64;

                    space
                        .ensure_pns(Epoch::Initial, path_id, &mut self.rng)
                        .next_packet_number = self.spaces[Epoch::Initial]
                        .ensure_pns(Epoch::Initial, path_id, &mut self.rng)
                        .next_packet_number;

                    space.pending.crypto.push_back(Crypto {
                        offset: 0,
                        data: client_hello,
                    });
                    space
                };

                // Retransmit all 0-RTT data
                let zero_rtt = mem::take(
                    &mut self.spaces[Epoch::Data]
                        .ensure_pns(Epoch::Data, path_id, &mut self.rng)
                        .sent_packets,
                );
                for info in zero_rtt.into_values() {
                    self.paths
                        .get_mut(&path_id)
                        .unwrap() // safe: the path is sure to exist after `handle_packet`
                        .remove_in_flight(&info);
                    self.spaces[Epoch::Data].pending |= info.retransmits;
                }
                self.streams.retransmit_all_for_0rtt();

                let token_len = packet.payload.len() - 16;
                let ConnectionSide::Client { ref mut token, .. } = self.side else {
                    unreachable!("we already short-circuited if we're server");
                };
                *token = packet.payload.freeze().split_to(token_len);
                self.state = State::Handshake(state::Handshake {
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
                if rem_cid != self.rem_handshake_cid {
                    debug!(
                        "discarding packet with mismatched remote CID: {} != {}",
                        self.rem_handshake_cid, rem_cid
                    );
                    return Ok(());
                }
                self.on_initial_path_validated();

                self.process_early_payload(now, packet)?;
                if self.state.is_closed() {
                    return Ok(());
                }

                if self.crypto.is_handshaking() {
                    trace!("handshake ongoing");
                    return Ok(());
                }

                if self.side.is_client() {
                    // Client-only because server params were set from the client's Initial
                    let params =
                        self.crypto
                            .transport_parameters()?
                            .ok_or_else(|| TransportError {
                                code: TransportErrorCode::crypto(0x6d),
                                frame: None,
                                reason: "transport parameters missing".into(),
                            })?;

                    if self.has_0rtt() {
                        if !self.crypto.early_data_accepted().unwrap() {
                            debug_assert!(self.side.is_client());
                            debug!("0-RTT rejected");
                            self.accepted_0rtt = false;
                            self.streams.zero_rtt_rejected();

                            // Discard already-queued frames
                            self.spaces[Epoch::Data].pending = Retransmits::default();

                            // Discard 0-RTT packets
                            let sent_packets = mem::take(
                                &mut self.spaces[Epoch::Data]
                                    .ensure_pns(Epoch::Data, path_id, &mut self.rng)
                                    .sent_packets,
                            );
                            for packet in sent_packets.into_values() {
                                self.paths
                                    .get_mut(&path_id)
                                    .unwrap() // safe: the path is sure to exist after `handle_packet`
                                    .remove_in_flight(&packet);
                            }
                        } else {
                            self.accepted_0rtt = true;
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
                    self.spaces[Epoch::Data].pending.handshake_done = true;
                    self.discard_spaces(now, Epoch::Handshake, path_id);
                }

                self.events.push_back(Event::Connected);
                self.state = State::Established;
                trace!("established");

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
                    self.rem_cids
                        .get_mut(&path_id)
                        .expect("Initial packet must have remote CID")
                        .update_initial_cid(rem_cid);
                    self.rem_handshake_cid = rem_cid;
                    self.orig_rem_cid = rem_cid;
                    state.rem_cid_set = true;
                    self.state = State::Handshake(state);
                } else if rem_cid != self.rem_handshake_cid {
                    debug!(
                        "discarding packet with mismatched remote CID: {} != {}",
                        self.rem_handshake_cid, rem_cid
                    );
                    return Ok(());
                }

                let starting_space = self.highest_epoch;
                self.process_early_payload(now, packet)?;

                if self.side.is_server()
                    && starting_space == Epoch::Initial
                    && self.highest_epoch != Epoch::Initial
                {
                    let params =
                        self.crypto
                            .transport_parameters()?
                            .ok_or_else(|| TransportError {
                                code: TransportErrorCode::crypto(0x6d),
                                frame: None,
                                reason: "transport parameters missing".into(),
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
        debug_assert_ne!(packet.header.epoch(), Epoch::Data);
        let payload_len = packet.payload.len();
        let mut ack_eliciting = false;
        for result in frame::Iter::new(packet.payload.freeze(), false)? {
            let frame = result?;
            let span = match frame {
                Frame::Padding => continue,
                _ => Some(trace_span!("frame", ty = %frame.ty())),
            };

            self.stats.frame_rx.record(&frame);

            let _guard = span.as_ref().map(|x| x.enter());
            ack_eliciting |= frame.is_ack_eliciting();

            // Process frames
            match frame {
                Frame::Padding | Frame::Ping => {}
                Frame::Crypto(frame) => {
                    self.read_crypto(packet.header.epoch(), &frame, payload_len)?;
                }
                Frame::Ack(ack) => {
                    self.on_ack_received(now, packet.header.epoch(), ack)?;
                }
                Frame::Close(reason) => {
                    self.error = Some(reason.into());
                    self.state = State::Draining;
                    return Ok(());
                }
                _ => {
                    let mut err =
                        TransportError::PROTOCOL_VIOLATION("illegal frame type in handshake");
                    err.frame = Some(frame.ty());
                    return Err(err);
                }
            }
        }

        if ack_eliciting {
            // In the initial and handshake spaces, ACKs must be sent immediately
            self.spaces[packet.header.epoch()]
                .ensure_pns(packet.header.epoch(), PathId::INITIAL, &mut self.rng)
                .pending_acks
                .set_immediate_ack_required();
        }

        self.write_crypto();
        Ok(())
    }

    fn process_payload(
        &mut self,
        now: Instant,
        addresses: FourTuple,
        path_id: PathId,
        number: u64,
        packet: Packet,
    ) -> Result<(), TransportError> {
        let payload = packet.payload.freeze();
        let mut is_probing_packet = true;
        let mut close = None;
        let payload_len = payload.len();
        self.stats
            .paths
            .entry(path_id)
            .or_default()
            .received_packets += 1;
        self.stats.paths.entry(path_id).or_default().received_bytes += payload_len as u64;
        let mut ack_eliciting = false;
        #[cfg(feature = "recv-ts")]
        let ack_has_timestamps =
            self.peer_params.max_receive_timestamps_per_ack.is_some() && packet.header.is_1rtt();
        #[cfg(not(feature = "recv-ts"))]
        let ack_has_timestamps = false;

        let local = addresses.local;
        let remote = addresses.remote;
        for result in frame::Iter::new(payload, ack_has_timestamps)? {
            let mut is_multipath_frame = false;
            let frame = result?;
            let span = match frame {
                Frame::Padding => continue,
                _ => Some(trace_span!("frame", ty = %frame.ty())),
            };

            self.stats.frame_rx.record(&frame);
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

            // Check whether this could be a probing packet
            match frame {
                Frame::Padding
                | Frame::PathChallenge(_)
                | Frame::PathResponse(_)
                | Frame::NewConnectionId(_) => {}
                _ => {
                    is_probing_packet = false;
                }
            }

            match frame {
                Frame::Ack(ref ack) if ack.path_id.is_some() => is_multipath_frame = true,
                Frame::NewConnectionId(ref new_cid) if new_cid.path_id.is_some() => {
                    is_multipath_frame = true
                }
                Frame::RetireConnectionId(ref retire_cid) if retire_cid.path_id.is_some() => {
                    is_multipath_frame = true
                }
                Frame::PathAbandon(_)
                | Frame::PathStatus(_)
                | Frame::MaxPathId { .. }
                | Frame::PathsBlocked { .. }
                | Frame::PathCidsBlocked { .. } => is_multipath_frame = true,
                _ => {}
            }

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
                    self.read_crypto(Epoch::Data, &frame, payload_len)?;
                }
                Frame::Stream(frame) => {
                    let Some(path) = self.paths.get(&path_id) else {
                        debug!(%path_id, "discarding STREAM frame for unknown path");
                        continue;
                    };
                    if self
                        .streams
                        .received(frame, payload_len, path_id, path.data.rtt.get(), now)?
                        .should_transmit()
                    {
                        self.spaces[Epoch::Data].pending.max_data = true;
                    }
                }
                Frame::Ack(ack) => {
                    self.on_ack_received(now, Epoch::Data, ack)?;
                }
                Frame::Padding | Frame::Ping => {}
                Frame::Close(reason) => {
                    close = Some(reason);
                }
                Frame::PathChallenge(token) => {
                    let path_data = self.path_data_mut(path_id);
                    let local = path_data.addresses.local;
                    path_data.path_responses.push(number, token, remote);
                    if remote == path_data.addresses.remote && path_data.validated {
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
                    self.spaces[Epoch::Data]
                        .pns_mut(path_id)
                        .unwrap() // safe: called after `ensure_pns` in `handle_packet`
                        .pending_acks
                        .set_immediate_ack_required();
                }
                Frame::PathResponse(token) => {
                    // Should always be `Some` as we ensured the path exists at `handle_packet`
                    let path = self
                        .paths
                        .get_mut(&path_id)
                        .expect("path must exist when processing the packet's payload");
                    if path.data.challenge == Some(token) && remote == path.data.addresses.remote {
                        trace!("new path validated");
                        self.timers.stop(Timer::PathValidation(path_id));
                        path.data.challenge = None;
                        path.data.validated = true;
                        if let Some((_, ref mut prev_path)) = path.prev {
                            prev_path.challenge = None;
                            prev_path.challenge_pending = false;
                        } else {
                            self.events
                                .push_back(Event::Path(PathEvent::Validated { id: path_id }));
                        }
                        self.spaces[Epoch::Data]
                            .pns_mut(path_id)
                            .unwrap()
                            .pending_acks
                            .set_immediate_ack_required();
                    } else {
                        warn!(token, "ignoring invalid PATH_RESPONSE for path {}", path_id);
                    }
                }
                Frame::MaxData(bytes) => {
                    self.streams.received_max_data(bytes);
                }
                Frame::MaxStreamData { id, offset } => {
                    self.streams.received_max_stream_data(id, offset)?;
                }
                Frame::MaxStreams { dir, count } => {
                    self.streams.received_max_streams(dir, count)?;
                }
                Frame::ResetStream(frame) => {
                    if self.streams.received_reset(frame)?.should_transmit() {
                        self.spaces[Epoch::Data].pending.max_data = true;
                    }
                }
                Frame::DataBlocked { offset } => {
                    debug!(offset, "peer claims to be blocked at connection level");
                }
                Frame::StreamDataBlocked { id, offset } => {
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
                Frame::StreamsBlocked { dir, limit } => {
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
                Frame::RetireConnectionId(frame) => {
                    let path_id = frame.path_id.unwrap_or_default();
                    if path_id > self.local_max_path_id {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "(PATH_)RETIRE_CONNECTION_ID with path ID larger than announced max path ID",
                        ));
                    }
                    let sequence = frame.sequence;
                    let allow_more_cids = self
                        .local_cid_states
                        .get_mut(&path_id)
                        .ok_or_else(|| {
                            TransportError::PROTOCOL_VIOLATION(
                                "(PATH_)RETIRE_CONNECTION_ID received but no path CID state found",
                            )
                        })?
                        .on_cid_retirement(sequence, self.peer_params.issue_cids_limit())?;
                    self.endpoint_events
                        .push_back(EndpointEventInner::RetireConnectionId(
                            now,
                            path_id,
                            sequence,
                            allow_more_cids,
                        ));
                }
                Frame::NewConnectionId(frame) => {
                    // If multipath is enabled but still receiving `NEW_CONNECTION_ID` frames,
                    // we automatically map them to the initial path.
                    // What if the path ID 0 is abandoned?
                    // TODO(@bastienvty): Should silently ignore as described in draft:
                    // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-15#section-4-3
                    let path_id = frame.path_id.unwrap_or_default();
                    trace!(
                        path_id = %path_id,
                        sequence = frame.sequence,
                        id = %frame.id,
                        retire_prior_to = frame.retire_prior_to,
                    );
                    if path_id > self.local_max_path_id {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "(PATH_)NEW_CONNECTION_ID with path ID larger than announced max path ID",
                        ));
                    }

                    let entry = self.rem_cids.entry(path_id);
                    let is_new_path = matches!(entry, Entry::Vacant(_));
                    let rem_cids = entry.or_insert(CidQueue::new(frame.id));

                    if is_new_path && path_id != PathId::INITIAL {
                        self.events
                            .push_back(Event::Path(PathEvent::Issued { id: path_id }));
                    }

                    if rem_cids.active().is_empty() {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "(PATH_)NEW_CONNECTION_ID when CIDs aren't in use",
                        ));
                    }
                    if frame.retire_prior_to > frame.sequence {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "(PATH_)NEW_CONNECTION_ID retiring unissued CIDs",
                        ));
                    }

                    use crate::cid_queue::InsertError;
                    match rem_cids.insert(frame) {
                        Ok(None) => {}
                        Ok(Some((None, reset_token))) => {
                            // No CIDs were retired, but we still got a reset token.
                            self.set_reset_token(path_id, reset_token, Some(remote));
                        }
                        Ok(Some((Some(retired), reset_token))) => {
                            let pending_retired = &mut self.spaces[Epoch::Data].pending.retire_cids;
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
                            self.set_reset_token(path_id, reset_token, Some(remote));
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
                            self.spaces[Epoch::Data]
                                .pending
                                .retire_cids
                                .push((path_id, frame.sequence));
                            continue;
                        }
                    };

                    if self.side.is_server()
                        && path_id == PathId::INITIAL
                        && self.rem_cids.get(&path_id).unwrap().active_seq() == 0
                    {
                        // We're a server still using the initial remote CID for the client, so
                        // let's switch immediately to enable clientside stateless resets.
                        self.update_rem_cid(path_id);
                    }
                }
                Frame::NewToken(NewToken { token }) => {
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
                    let pns = self.spaces[Epoch::Data].pns_mut(path_id).ok_or(
                        TransportError::PROTOCOL_VIOLATION(
                            "AckFrequency frame received on unknown path",
                        ),
                    )?;

                    if !self
                        .ack_frequency
                        .ack_frequency_received(&ack_frequency, &mut pns.pending_acks)?
                    {
                        // The AckFrequency frame is stale (we have already received a more recent one)
                        continue;
                    }

                    for (&path_id, pns) in self.spaces[Epoch::Data].pns.iter_mut() {
                        // Our `max_ack_delay` has been updated, so we may need to adjust its associated
                        // timeout
                        if let Some(timeout) = pns
                            .pending_acks
                            .max_ack_delay_timeout(self.ack_frequency.max_ack_delay)
                        {
                            self.timers.set(Timer::MaxAckDelay(path_id), timeout);
                        }
                    }
                }
                Frame::ImmediateAck => {
                    // This frame can only be sent in the Data space
                    for pns in self.spaces[Epoch::Data].pns.values_mut() {
                        pns.pending_acks.set_immediate_ack_required();
                    }
                }
                Frame::HandshakeDone => {
                    if self.side.is_server() {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "client sent HANDSHAKE_DONE",
                        ));
                    }
                    if self.spaces[Epoch::Handshake].crypto.is_some() {
                        self.discard_spaces(now, Epoch::Handshake, path_id);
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
                            let reason = Close::Connection(frame::ConnectionClose {
                                error_code: TransportErrorCode::PROTOCOL_VIOLATION,
                                frame_type: Some(FrameType::PATH_ABANDON),
                                reason: Bytes::from_static(b"cannot abandon last remaining path"),
                            });
                            self.close_inner(now, reason.clone());
                            self.error = Some(reason.into());
                        }
                    }
                    self.timers.set(
                        Timer::PathAbandon(id),
                        now + 3 * self.pto(Epoch::Data, path_id),
                    );
                    self.timers.stop(Timer::PathNotAbandon(id));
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
                Frame::MaxPathId { max_path_id } => {
                    let old_max = self.rem_max_path_id;
                    self.rem_max_path_id = self.rem_max_path_id.max(max_path_id);
                    if self.rem_max_path_id > old_max {
                        self.issue_first_path_cids(
                            now,
                            PathId(old_max.0 + 1),
                            self.negotiated_max_path_id().unwrap(), // safe: multipath is enabled
                        );
                    } else {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "MAX_PATH_ID frame violates monotonicity with a lower value",
                        ));
                    }
                }
                Frame::PathsBlocked { max_path_id } => {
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
                Frame::PathCidsBlocked {
                    path_id,
                    next_sequence,
                } => {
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
                        .local_cid_states
                        .get(&path_id)
                        .map_or(0, |state| state.max_active_seq() + 1);
                    if next_sequence > cur_next_seq {
                        return Err(TransportError::PROTOCOL_VIOLATION(
                            "PATH_CIDS_BLOCKED with next_sequence higher than local next sequence",
                        ));
                    }
                    // Peer lacks CIDs for the path, to avoid amplification attacks we ensure by either
                    // issuing the first CIDs if it doesn't have any or by requesting the remaining ones.
                    if next_sequence == 0 {
                        self.issue_first_path_cids(now, path_id, path_id);
                    } else if !self.local_cid_states.contains_key(&path_id)
                        || next_sequence < cur_next_seq
                    {
                        // next_seq is not 0 and we never sent CIDs for this path or it is
                        // lower than current value, this is an error, we ignore the frame
                        break;
                    } else {
                        // If the peer has at least one space for a new CID, we request the next CID.
                        // If he does not and did not retire CIDs before sending this frame, we ignore the frame.
                        let n = self
                            .local_cid_states
                            .get(&path_id)
                            .unwrap() // safe here because we know for sure it exists
                            .space(self.peer_params.issue_cids_limit());
                        if n > 0 {
                            self.endpoint_events
                                .push_back(EndpointEventInner::NeedIdentifiers(now, path_id, n));
                        }
                    }
                }
            }
        }

        // The `ensure_pns` call will create a new PNS if necessary, so we can safely
        // call `pns` and `pns_mut` afterwards.`
        let space = self.spaces[Epoch::Data].ensure_pns(Epoch::Data, path_id, &mut self.rng);
        if space
            .pending_acks
            .packet_received(now, number, ack_eliciting, &space.dedup)
        {
            if self.abandoned_paths.contains(&path_id) {
                space.pending_acks.set_immediate_ack_required();
            } else {
                self.timers.set(
                    Timer::MaxAckDelay(path_id),
                    now + self.ack_frequency.max_ack_delay,
                );
            }
        }

        // Issue stream ID credit due to ACKs of outgoing finish/resets and incoming finish/resets
        // on stopped streams. Incoming finishes/resets on open streams are not handled here as they
        // are only freed, and hence only issue credit, once the application has been notified
        // during a read on the stream.
        let pending = &mut self.spaces[Epoch::Data].pending;
        self.streams.queue_max_stream_id(pending);

        if let Some(reason) = close {
            self.error = Some(reason.into());
            self.state = State::Draining;
            self.close = true;
        }

        let addresses = self.path_data(path_id).addresses;
        if remote != addresses.remote
            && !is_probing_packet
            && number == self.spaces[Epoch::Data].pns(path_id).unwrap().rx_packet
        {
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
            && !is_probing_packet
            && number == self.spaces[Epoch::Data].pns(path_id).unwrap().rx_packet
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

    fn migrate(&mut self, now: Instant, remote: SocketAddr, path_id: PathId) {
        trace!(%remote, "migration initiated");
        // Reset rtt/congestion state for new path unless it looks like a NAT rebinding.
        // Note that the congestion window will not grow until validation terminates. Helps mitigate
        // amplification attacks performed by spoofing source addresses.
        let prev_pto = self.pto(Epoch::Data, path_id);
        let path = self
            .paths
            .get_mut(&path_id)
            .expect("migration on unknown path");
        let generation = self
            .path_migration_counter
            .get(&path_id)
            .expect("migration counter for path must exist")
            .wrapping_add(1);
        self.path_migration_counter.insert(path_id, generation);
        let local = path.data.addresses.local;
        let mut new_path = if remote.is_ipv4() && remote.ip() == path.data.addresses.remote.ip() {
            PathData::from_previous(remote, &path.data, generation, now)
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
                &self.config,
                path_id,
            )
        };
        #[cfg(feature = "recv-ts")]
        if new_path.ack_timestamp_builder.is_none() {
            new_path.ack_timestamp_builder = path.data.ack_timestamp_builder.clone();
        }
        new_path.challenge = Some(self.rng.random());
        new_path.challenge_pending = true;

        let mut prev = mem::replace(&mut path.data, new_path);
        // Don't clobber the original path if the previous one hasn't been validated yet
        if prev.challenge.is_some() {
            prev.challenge = Some(self.rng.random());
            prev.challenge_pending = true;
            // We haven't updated the remote CID yet, this captures the remote CID we were using on
            // the previous path.
            // TODO(@bastienvty): Handle better failure if no rem_cid for path_id
            let rem_cid = self
                .rem_cids
                .get(&path_id)
                .map(|cid_queue| cid_queue.active())
                .unwrap_or_else(|| {
                    // If path_id doesn't exist, fall back to initial path
                    self.rem_cids
                        .get(&PathId::INITIAL)
                        .map(|cid_queue| cid_queue.active())
                        .expect("initial path CID must exist")
                });
            path.prev = Some((rem_cid, prev));
        }

        self.timers.set(
            Timer::PathValidation(path_id),
            now + 3 * cmp::max(self.pto(Epoch::Data, path_id), prev_pto),
        );
    }

    /// Handle a change in the local address, i.e. an active migration
    pub fn local_address_changed(&mut self, path_id: PathId) {
        self.update_rem_cid(path_id);
        self.ping_on_path(path_id);
    }

    /// Switch to a previously unused remote connection ID, if possible
    fn update_rem_cid(&mut self, path_id: PathId) {
        if let Some(rem_cid) = self.rem_cids.get_mut(&path_id) {
            let (reset_token, retired) = match rem_cid.next() {
                Some(x) => x,
                None => return,
            };

            // Retire the current remote CID and any CIDs we had to skip.
            self.spaces[Epoch::Data]
                .pending
                .retire_cids
                .extend(retired.map(|seq| (path_id, seq)));
            self.set_reset_token(path_id, reset_token, None);
        }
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
    fn set_reset_token(
        &mut self,
        path_id: PathId,
        reset_token: ResetToken,
        remote: Option<SocketAddr>,
    ) {
        let remote = remote.unwrap_or_else(|| self.path_data(path_id).addresses.remote);
        self.endpoint_events
            .push_back(EndpointEventInner::ResetToken(path_id, remote, reset_token));

        self.stateless_reset_tokens.insert(path_id, reset_token);
    }

    /// Issue an initial set of connection IDs to the peer upon connection
    fn issue_first_cids(&mut self, now: Instant) {
        if let Some(cid_state) = self.local_cid_states.get(&PathId::INITIAL) {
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
        // Only iterate through the new path IDs that need CIDs
        for path_id_value in from_path_id.0..=to_path_id.0 {
            let path_id = PathId(path_id_value);

            // Skip if this path already has issued CIDs
            if self.rem_cids.contains_key(&path_id) {
                continue;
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

    fn populate_packet(
        &mut self,
        now: Instant,
        epoch: Epoch,
        path_id: PathId,
        path_exclusive_only: bool,
        buf: &mut Vec<u8>,
        max_size: usize,
        pn: u64,
        #[cfg(feature = "recv-ts")] short_header: bool,
    ) -> SentFrames {
        let mut sent = SentFrames::default();
        let multipath = epoch == Epoch::Data && self.multipath_enabled();
        let path_id_size_bound = if multipath { frame::MP_SIZE_BOUND } else { 0 };

        // PATH_ABANDON
        while !path_exclusive_only && multipath && buf.len() + PathAbandon::SIZE_BOUND < max_size {
            let (path_id, error_code) = match self.spaces[epoch].pending.path_abandons.iter().next()
            {
                Some((&to_be_abandoned_path_id, &error_code))
                    // the current path should never be used for closing itself
                    if to_be_abandoned_path_id != path_id =>
                {
                    (to_be_abandoned_path_id, error_code)
                }
                _ => break,
            };

            trace!(
                "PATH_ABANDON for path ID {} with error code {:?}",
                path_id, error_code
            );
            let abandon = PathAbandon {
                path_id,
                error_code,
            };
            abandon.encode(buf);
            sent.retransmits
                .get_or_create()
                .path_abandons
                .insert(path_id, error_code);
            self.stats.frame_tx.path_abandon += 1;

            self.timers.reset(
                Timer::PathNotAbandon(path_id),
                now + 3 * self.pto_max_path(Epoch::Data),
            );
            self.spaces[epoch].pending.path_abandons.remove(&path_id);
        }

        let path = self
            .paths
            .get_mut(&path_id)
            .expect("path must exist to populate packet");
        let space = &mut self.spaces[epoch];
        let is_0rtt = epoch == Epoch::Data && space.crypto.is_none();
        // Ensure the packet number space exists and is initialized, can then use unwrap safely
        space
            .ensure_pns(epoch, path_id, &mut self.rng)
            .pending_acks
            .maybe_ack_non_eliciting();

        // HANDSHAKE_DONE
        if !is_0rtt
            && !path_exclusive_only
            && mem::replace(&mut space.pending.handshake_done, false)
        {
            buf.write(FrameType::HANDSHAKE_DONE);
            sent.retransmits.get_or_create().handshake_done = true;
            // This is just a u8 counter and the frame is typically just sent once
            self.stats.frame_tx.handshake_done =
                self.stats.frame_tx.handshake_done.saturating_add(1);
        }

        // PATH_RESPONSE
        if buf.len() + 9 < max_size && epoch == Epoch::Data {
            if let Some(token) = path
                .data
                .path_responses
                .pop_on_path(path.data.addresses.remote)
            {
                sent.non_retransmits = true;
                sent.requires_padding = true;
                trace!("PATH_RESPONSE {:08x}", token);
                buf.write(FrameType::PATH_RESPONSE);
                buf.write(token);
                self.stats.frame_tx.path_response += 1;
            }
        }

        // PATH_CHALLENGE
        if buf.len() + 9 < max_size && epoch == Epoch::Data {
            // Transmit challenges with every outgoing frame on an unvalidated path
            if let Some(token) = path.data.challenge {
                // But only send a packet solely for that purpose at most once
                path.data.challenge_pending = false;
                sent.non_retransmits = true;
                sent.requires_padding = true;
                trace!("PATH_CHALLENGE {:08x}", token);
                buf.write(FrameType::PATH_CHALLENGE);
                buf.write(token);
                self.stats.frame_tx.path_challenge += 1;
            }
        }

        // PING
        if let Some(_) = space.pns_mut(path_id).unwrap().ping_pending.get(&path_id) {
            trace!("PING");
            buf.write(FrameType::PING);
            sent.non_retransmits = true;
            self.stats.frame_tx.ping += 1;
            space
                .pns_mut(path_id)
                .unwrap()
                .ping_pending
                .remove(&path_id);
        }

        // IMMEDIATE_ACK
        if mem::replace(
            &mut space.pns_mut(path_id).unwrap().immediate_ack_pending,
            false,
        ) {
            trace!("IMMEDIATE_ACK");
            buf.write(FrameType::IMMEDIATE_ACK);
            sent.non_retransmits = true;
            self.stats.frame_tx.immediate_ack += 1;
        }

        // ACK
        if space.pns(path_id).unwrap().pending_acks.can_send() {
            self.populate_acks(
                now,
                path_id,
                &mut sent,
                epoch,
                #[cfg(feature = "recv-ts")]
                short_header,
                buf,
            );
        }
        let path = self
            .paths
            .get_mut(&path_id)
            .expect("path must exist to populate packet");
        let space = &mut self.spaces[epoch];

        // ACK_FREQUENCY
        if !path_exclusive_only && mem::replace(&mut space.pending.ack_frequency, false) {
            let sequence_number = self.ack_frequency.next_sequence_number();

            // Safe to unwrap because this is always provided when ACK frequency is enabled
            let config = self.config.ack_frequency_config.as_ref().unwrap();

            // Ensure the delay is within bounds to avoid a PROTOCOL_VIOLATION error
            let max_ack_delay = self.ack_frequency.candidate_max_ack_delay(
                path.data.rtt.get(),
                config,
                &self.peer_params,
            );

            trace!(?max_ack_delay, "ACK_FREQUENCY");

            AckFrequency {
                sequence: sequence_number,
                ack_eliciting_threshold: config.ack_eliciting_threshold,
                request_max_ack_delay: max_ack_delay.as_micros().try_into().unwrap_or(VarInt::MAX),
                reordering_threshold: config.reordering_threshold,
            }
            .encode(buf);

            sent.retransmits.get_or_create().ack_frequency = true;

            self.ack_frequency.ack_frequency_sent(pn, max_ack_delay);
            self.stats.frame_tx.ack_frequency += 1;
        }

        // CRYPTO
        while !is_0rtt && !path_exclusive_only && buf.len() + Crypto::SIZE_BOUND < max_size {
            let mut frame = match space.pending.crypto.pop_front() {
                Some(x) => x,
                None => break,
            };

            // Calculate the maximum amount of crypto data we can store in the buffer.
            // Since the offset is known, we can reserve the exact size required to encode it.
            // For length we reserve 2bytes which allows to encode up to 2^14,
            // which is more than what fits into normally sized QUIC frames.
            let max_crypto_data_size = max_size
                - buf.len()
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
            trace!(
                "CRYPTO: off {} len {}",
                truncated.offset,
                truncated.data.len()
            );
            truncated.encode(buf);
            self.stats.frame_tx.crypto += 1;
            sent.retransmits.get_or_create().crypto.push_back(truncated);
            if !frame.data.is_empty() {
                frame.offset += len as u64;
                space.pending.crypto.push_front(frame);
            }
        }

        if epoch == Epoch::Data {
            self.streams.write_control_frames(
                buf,
                &mut space.pending,
                &mut sent.retransmits,
                &mut self.stats.frame_tx,
                max_size,
            );
        }

        // 1-RTT MPQUIC frames
        if !path_exclusive_only && multipath {
            // PATH_STATUS_AVAILABLE or PATH_STATUS_BACKUP
            while buf.len() + PathStatus::SIZE_BOUND < max_size {
                let path_id = match space.pending.path_status_updates.iter().next() {
                    Some(x) => *x,
                    None => break,
                };
                space.pending.path_status_updates.remove(&path_id);
                let Some(state) = self.paths.get_mut(&path_id) else {
                    // Path was removed before we could send the update, skip it
                    continue;
                };
                let status = state.data.path_status.local_status();
                let frame_name = match status {
                    PathStatusType::Available => "PATH_STATUS_AVAILABLE",
                    PathStatusType::Backup => "PATH_STATUS_BACKUP",
                };
                trace!(
                    path_id = %path_id,
                    path_status = ?state.data.path_status,
                    frame_name = %frame_name
                );
                let next_sequence = state.data.path_status.next_sequence();
                status.to_frame(path_id, next_sequence).encode(buf);
                sent.retransmits
                    .get_or_create()
                    .path_status_updates
                    .insert(path_id);
                match status {
                    PathStatusType::Available => self.stats.frame_tx.path_status_available += 1,
                    PathStatusType::Backup => self.stats.frame_tx.path_status_backup += 1,
                }
            }

            // MAX_PATH_ID
            if space.pending.max_path_id && buf.len() + path_id_size_bound < max_size {
                space.pending.max_path_id = false;
                trace!(val = %self.local_max_path_id, "MAX_PATH_ID");

                buf.write(FrameType::MAX_PATH_ID);
                buf.write(self.local_max_path_id);
                sent.retransmits.get_or_create().max_path_id = true;
                self.stats.frame_tx.max_path_id += 1;
            }

            // PATHS_BLOCKED
            if space.pending.paths_blocked && buf.len() + path_id_size_bound < max_size {
                space.pending.paths_blocked = false;
                trace!(val = %self.rem_max_path_id, "PATHS_BLOCKED");

                buf.write(FrameType::PATHS_BLOCKED);
                buf.write(self.rem_max_path_id);
                sent.retransmits.get_or_create().paths_blocked = true;
                self.stats.frame_tx.paths_blocked += 1;
            }

            // PATH_CIDS_BLOCKED
            while buf.len() + path_id_size_bound + 8 < max_size {
                let blocked_path_id = match space.pending.path_cids_blocked.iter().next() {
                    Some(x) => *x,
                    None => break,
                };
                space.pending.path_cids_blocked.remove(&blocked_path_id);
                let next_sequence = match self.rem_cids.get(&blocked_path_id) {
                    Some(cid) => cid.active_seq() + 1,
                    None => 0,
                };

                trace!(
                    path_id = %blocked_path_id,
                    next_sequence = next_sequence,
                    "PATH_CIDS_BLOCKED"
                );
                buf.write(FrameType::PATH_CIDS_BLOCKED);
                buf.write(blocked_path_id);
                buf.write_var(next_sequence);
                sent.retransmits
                    .get_or_create()
                    .path_cids_blocked
                    .insert(blocked_path_id);
                self.stats.frame_tx.path_cids_blocked += 1;
            }
        }

        // NEW_CONNECTION_ID or PATH_NEW_CONNECTION_ID if multipath is enabled
        while !path_exclusive_only
            && buf.len() + path_id_size_bound + NewConnectionId::SIZE_BOUND < max_size
        {
            let issued = match space.pending.new_cids.pop() {
                Some(x) => x,
                None => break,
            };

            let frame_name = if multipath {
                "PATH_NEW_CONNECTION_ID"
            } else {
                "NEW_CONNECTION_ID"
            };
            trace!(
                path_id = %issued.path_id,
                sequence = issued.sequence,
                id = %issued.id,
                frame_name
            );
            let Some(retire_prior_to) = self
                .local_cid_states
                .get(&issued.path_id)
                .map(|state| state.retire_prior_to())
            else {
                // A NEW_CONNECTION_ID was issued for a path with no CID state, ignore it
                continue;
            };
            NewConnectionId {
                path_id: multipath.then_some(issued.path_id),
                sequence: issued.sequence,
                retire_prior_to,
                id: issued.id,
                reset_token: issued.reset_token,
            }
            .encode(buf);
            sent.retransmits.get_or_create().new_cids.push(issued);
            if multipath {
                self.stats.frame_tx.path_new_connection_id += 1;
            } else {
                self.stats.frame_tx.new_connection_id += 1;
            }
        }

        // RETIRE_CONNECTION_ID or PATH_RETIRE_CONNECTION_ID if multipath is enabled
        while !path_exclusive_only
            && buf.len() + path_id_size_bound + RetireConnectionId::SIZE_BOUND < max_size
        {
            let ret = match space.pending.retire_cids.pop() {
                Some(x) => x,
                None => break,
            };
            let frame_name = if multipath {
                "PATH_RETIRE_CONNECTION_ID"
            } else {
                "RETIRE_CONNECTION_ID"
            };
            trace!(path_id = %ret.0, sequence = ret.1, frame_name);
            RetireConnectionId {
                path_id: multipath.then_some(ret.0),
                sequence: ret.1,
            }
            .encode(buf);
            sent.retransmits.get_or_create().retire_cids.push(ret);
            if multipath {
                self.stats.frame_tx.path_retire_connection_id += 1;
            } else {
                self.stats.frame_tx.retire_connection_id += 1;
            }
        }

        // DATAGRAM
        let mut sent_datagrams = false;
        while !path_exclusive_only
            && buf.len() + Datagram::SIZE_BOUND < max_size
            && epoch == Epoch::Data
        {
            match self.datagrams.write(buf, max_size) {
                true => {
                    sent_datagrams = true;
                    sent.non_retransmits = true;
                    self.stats.frame_tx.datagram += 1;
                }
                false => break,
            }
        }
        if self.datagrams.send_blocked && sent_datagrams {
            self.events.push_back(Event::DatagramsUnblocked);
            self.datagrams.send_blocked = false;
        }

        // NEW_TOKEN
        if !path_exclusive_only {
            while let Some(remote_addr) = space.pending.new_tokens.pop() {
                debug_assert_eq!(epoch, Epoch::Data);
                let ConnectionSide::Server { server_config } = &self.side else {
                    panic!("NEW_TOKEN frames should not be enqueued by clients");
                };

                if remote_addr != self.paths.get(&path_id).unwrap().data.addresses.remote {
                    // NEW_TOKEN frames contain tokens bound to a client's IP address, and are only
                    // useful if used from the same IP address.  Thus, we abandon enqueued NEW_TOKEN
                    // frames upon an path change. Instead, when the new path becomes validated,
                    // NEW_TOKEN frames may be enqueued for the new path instead.
                    continue;
                }

                let token = Token::new(
                    TokenPayload::Validation {
                        ip: remote_addr.ip(),
                        issued: server_config.time_source.now(),
                    },
                    &mut self.rng,
                );
                let new_token = NewToken {
                    token: token.encode(&*server_config.token_key).into(),
                };

                if buf.len() + new_token.size() >= max_size {
                    self.spaces[epoch].pending.new_tokens.push(remote_addr);
                    break;
                }

                new_token.encode(buf);
                sent.retransmits
                    .get_or_create()
                    .new_tokens
                    .push(remote_addr);
                self.stats.frame_tx.new_token += 1;
            }
        }

        // STREAM
        if !path_exclusive_only && epoch == Epoch::Data {
            sent.stream_frames =
                self.streams
                    .write_stream_frames(buf, max_size, self.config.send_fairness);
            self.stats.frame_tx.stream += sent.stream_frames.len() as u64;
        }

        sent
    }

    /// Write pending ACKs into a buffer
    ///
    /// This method assumes ACKs are pending, and should only be called if
    /// `!PendingAcks::ranges().is_empty()` returns `true` and that `pns(path_id)` returns `Some`.
    fn populate_acks(
        &mut self,
        now: Instant,
        path_id: PathId,
        sent: &mut SentFrames,
        epoch: Epoch,
        #[cfg(feature = "recv-ts")] is_short_header: bool,
        buf: &mut Vec<u8>,
    ) {
        let multipath = epoch == Epoch::Data && self.multipath_enabled();

        #[cfg(feature = "recv-ts")]
        let recv_timestamps = self
            .path_data_mut(path_id)
            .ack_timestamp_builder
            .as_mut()
            .and_then(|builder| {
                if is_short_header {
                    Some(builder.prepare())
                } else {
                    None
                }
            });

        let space = &mut self.spaces[epoch];
        let pns = space
            .pns(path_id)
            .expect("populate_acks called with no PNS");
        let ranges = pns.pending_acks.ranges();
        debug_assert!(!ranges.is_empty());

        // 0-RTT packets must never carry acks (which would have to be of handshake packets)
        debug_assert!(space.crypto.is_some(), "tried to send ACK in 0-RTT");
        let ecn = if self.receiving_ecn {
            Some(&pns.ecn_counters)
        } else {
            None
        };
        sent.largest_acked = ranges.max();

        let delay_micros = pns.pending_acks.ack_delay(now).as_micros() as u64;

        // TODO: This should come from `TransportConfig` if that gets configurable.
        let ack_delay_exp = TransportParameters::default().ack_delay_exponent;
        let delay = delay_micros >> ack_delay_exp.into_inner();

        trace!(
            "ACK {:?}, Delay = {}us",
            pns.pending_acks.ranges(),
            delay_micros
        );

        frame::Ack::encode(
            multipath.then_some(path_id),
            delay as _,
            pns.pending_acks.ranges(),
            ecn,
            #[cfg(feature = "recv-ts")]
            recv_timestamps,
            buf,
        );

        if multipath {
            self.stats.frame_tx.path_acks += 1;
        } else {
            self.stats.frame_tx.acks += 1;
        }
    }

    fn close_common(&mut self) {
        trace!("connection closed");
        self.timers.clear();
    }

    fn set_close_timer(&mut self, now: Instant) {
        self.timers.set(
            Timer::Close,
            now + 3 * self.pto_max_path(self.highest_epoch),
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
        if Some(self.orig_rem_cid) != params.initial_src_cid
            || (self.side.is_client()
                && (Some(self.initial_dst_cid) != params.original_dst_cid
                    || self.retry_src_cid != params.retry_src_cid))
        {
            return Err(TransportError::TRANSPORT_PARAMETER_ERROR(
                "CID authentication failure",
            ));
        }

        self.set_peer_params(params);

        if self.multipath_enabled() {
            self.packet_scheduler = self
                .config
                .packet_scheduler
                .as_ref()
                .map(|factory| factory.clone().build())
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
            self.rem_cids.get_mut(&path_id).expect("preferred address CID is missing").insert(NewConnectionId {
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
            self.local_max_path_id = local_max_path_id.into();
            self.rem_max_path_id = peer_max_path_id;
            trace!(local_max_path_id = %self.local_max_path_id, rem_max_path_id = %self.rem_max_path_id, "negotiated multipath parameters");
        }

        if let Some(token) = params.stateless_reset_token {
            self.stateless_reset_tokens.insert(path_id, token);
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
        let result = packet_crypto::decrypt_packet_body(
            packet,
            &self.spaces,
            self.multipath_enabled().then_some(path_id),
            self.zero_rtt_crypto.as_ref(),
            self.key_phase,
            self.prev_crypto.as_ref(),
            self.next_crypto.as_ref(),
        )?;

        let result = match result {
            Some(r) => r,
            None => return Ok(None),
        };

        if result.outgoing_key_update_acked {
            if let Some(prev) = self.prev_crypto.as_mut() {
                prev.end_packet = Some((result.number, now));
                self.set_key_discard_timer(now, packet.header.epoch());
            }
        }

        if result.incoming_key_update {
            trace!("key update authenticated");
            self.update_keys(Some((result.number, now)), true);
            self.set_key_discard_timer(now, packet.header.epoch());
        }

        Ok(Some(result.number))
    }

    fn update_keys(&mut self, end_packet: Option<(u64, Instant)>, remote: bool) {
        trace!("executing key update");
        // Generate keys for the key phase after the one we're switching to, store them in
        // `next_crypto`, make the contents of `next_crypto` current, and move the current keys into
        // `prev_crypto`.
        let new = self
            .crypto
            .next_1rtt_keys()
            .expect("only called for `Data` packets");
        self.key_phase_size = new
            .local
            .confidentiality_limit()
            .saturating_sub(KEY_UPDATE_MARGIN);
        let old = mem::replace(
            &mut self.spaces[Epoch::Data]
                .crypto
                .as_mut()
                .unwrap() // safe because update_keys() can only be triggered by short packets
                .packet,
            mem::replace(self.next_crypto.as_mut().unwrap(), new),
        );
        // Reset sent_with_keys for all PNS in Data epoch
        for pns in self.spaces[Epoch::Data].pns_values_mut() {
            pns.sent_with_keys = 0;
        }
        self.prev_crypto = Some(PrevCrypto {
            crypto: old,
            end_packet,
            update_unacked: remote,
        });
        self.key_phase = !self.key_phase;
    }

    fn peer_supports_ack_frequency(&self) -> bool {
        self.peer_params.min_ack_delay.is_some()
    }

    /// Send an IMMEDIATE_ACK frame to the remote endpoint
    ///
    /// According to the spec, this will result in an error if the remote endpoint does not support
    /// the Acknowledgement Frequency extension
    pub(crate) fn immediate_ack(&mut self, path_id: PathId) {
        if let Some(pns) = self.spaces[self.highest_epoch].pns_mut(path_id) {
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

        let decrypted_header = packet_crypto::unprotect_header(
            first_decode.clone(),
            &self.spaces,
            self.zero_rtt_crypto.as_ref(),
            self.stateless_reset_tokens.get(path_id).copied(),
        )?;

        let mut packet = decrypted_header.packet?;
        packet_crypto::decrypt_packet_body(
            &mut packet,
            &self.spaces,
            self.multipath_enabled().then_some(*path_id),
            self.zero_rtt_crypto.as_ref(),
            self.key_phase,
            self.prev_crypto.as_ref(),
            self.next_crypto.as_ref(),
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

    /// Whether no timers but keepalive, idle, rtt, pushnewcid, and key discard are running
    #[cfg(test)]
    pub(crate) fn is_idle(&self) -> bool {
        self.timers
            .into_iter()
            .filter(|(&t, _)| {
                !matches!(
                    t,
                    Timer::KeepAlive | Timer::PushNewCid(_) | Timer::KeyDiscard
                )
            })
            .map(|(&t, &time)| (t, time))
            .min_by_key(|&(_, time)| time)
            .map_or(true, |(timer, _)| timer == Timer::Idle)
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
        self.local_cid_states
            .get(&path_id)
            .map(|cid_state| cid_state.active_seq())
            .unwrap_or((0, 0))
    }

    #[cfg(test)]
    #[track_caller]
    pub(crate) fn active_local_path_cid_seq(&self, path_id: u32) -> (u64, u64) {
        self.local_cid_states
            .get(&PathId(path_id))
            .unwrap()
            .active_seq()
    }

    /// Instruct the peer to replace previously issued CIDs by sending a NEW_CONNECTION_ID frame
    /// with updated `retire_prior_to` field set to `v`
    #[cfg(test)]
    pub(crate) fn rotate_local_cid(&mut self, path_id: PathId, v: u64, now: Instant) {
        if let Some(cid_state) = self.local_cid_states.get_mut(&path_id) {
            let n = cid_state.assign_retire_seq(v);
            self.endpoint_events
                .push_back(EndpointEventInner::NeedIdentifiers(now, path_id, n));
        }
    }

    /// Check the current active remote CID sequence
    #[cfg(test)]
    pub(crate) fn active_rem_cid_seq(&self, path_id: PathId) -> u64 {
        self.rem_cids
            .get(&path_id)
            .map(|rem_cid| rem_cid.active_seq())
            .unwrap_or(0)
    }

    /// Returns the detected maximum udp payload size for the current path
    #[cfg(test)]
    pub(crate) fn path_mtu(&self) -> u16 {
        self.path_data(PathId(0)).current_mtu()
    }

    /// Whether we have 1-RTT data to send
    ///
    /// See also `self.spaces[Epoch::Data].pns(<path_id>).can_send()`
    fn can_send_1rtt(&self, path_id: PathId, max_size: usize, is_backup: bool) -> SendableFrames {
        let path_exclusive = self.paths.get(&path_id).is_some_and(|path| {
            path.data.challenge_pending
                || path
                    .prev
                    .as_ref()
                    .is_some_and(|(_, path)| path.challenge_pending)
                || !path.data.path_responses.is_empty()
        });

        let other = !is_backup && self.streams.can_send_stream_data()
            || self
                .datagrams
                .outgoing
                .front()
                .is_some_and(|x| x.size(true) <= max_size);

        SendableFrames {
            acks: false,
            other,
            path_exclusive,
        }
    }

    /// Terminate the connection instantly, without sending a close packet
    fn kill(&mut self, reason: ConnectionError) {
        self.close_common();
        self.error = Some(reason);
        self.state = State::Drained;
        self.endpoint_events.push_back(EndpointEventInner::Drained);
    }

    /// Storage size required for the largest packet known to be supported by all the paths
    ///
    /// Buffers passed to [`Connection::poll_transmit`] should be at least this large.
    pub fn current_max_mtu(&self) -> u16 {
        self.paths
            .values()
            .map(|path| path.data.current_mtu())
            .max()
            .unwrap_or(0)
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
            Some((pn, path_id)) => self.spaces[Epoch::Data]
                .pns(path_id)
                .map_or(no_pn_len, |pns| {
                    PacketNumber::new(pn, pns.largest_acked_packet.unwrap_or(0)).len()
                }),
            // Upper bound
            None => no_pn_len,
        };

        let cid_len = if let Some((_, path_id)) = pn_path {
            self.rem_cids
                .get(&path_id)
                .map_or(20, |cids| cids.active().len())
        } else {
            // TODO(@bastienvty): Good idea to check on all paths? Are they all the same length?
            self.rem_cids
                .values()
                .map(|cids| cids.active().len())
                .max()
                .unwrap_or(20)
        };

        // 1 byte for flags
        1 + cid_len + pn_len + self.tag_len_1rtt()
    }

    fn tag_len_1rtt(&self) -> usize {
        let key = match self.spaces[Epoch::Data].crypto.as_ref() {
            Some(crypto) => Some(&*crypto.packet.local),
            None => self.zero_rtt_crypto.as_ref().map(|x| &*x.packet),
        };
        // If neither Data nor 0-RTT keys are available, make a reasonable tag length guess. As of
        // this writing, all QUIC cipher suites use 16-byte tags. We could return `None` instead,
        // but that would needlessly prevent sending datagrams during 0-RTT.
        key.map_or(16, |x| x.tag_len())
    }

    /// Mark the path as validated, and enqueue NEW_TOKEN frames to be sent as appropriate
    fn on_initial_path_validated(&mut self) {
        let path_id = PathId::INITIAL;
        let path_data = self.path_data_mut(path_id);
        path_data.validated = true;
        let remote = path_data.addresses.remote;
        let ConnectionSide::Server { server_config } = &self.side else {
            return;
        };
        let new_tokens = &mut self.spaces[Epoch::Data as usize].pending.new_tokens;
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
        let timeout = self
            .paths
            .get(&path_id)
            .and_then(|p| p.data.mtud.black_hole_detection_timeout());
        match timeout {
            Some(t) => self.timers.set(Timer::BlackHoleDetection(path_id), t),
            None => self.timers.stop(Timer::BlackHoleDetection(path_id)),
        }
    }
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Connection")
            .field("handshake_cid", &self.handshake_cid)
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

#[allow(unreachable_pub)] // fuzzing only
#[derive(Clone)]
pub enum State {
    Handshake(state::Handshake),
    Established,
    Closed(state::Closed),
    Draining,
    /// Waiting for application to call close so we can dispose of the resources
    Drained,
}

impl State {
    fn closed<R: Into<Close>>(reason: R) -> Self {
        Self::Closed(state::Closed {
            reason: reason.into(),
        })
    }

    fn is_handshake(&self) -> bool {
        matches!(*self, Self::Handshake(_))
    }

    fn is_established(&self) -> bool {
        matches!(*self, Self::Established)
    }

    fn is_closed(&self) -> bool {
        matches!(*self, Self::Closed(_) | Self::Draining | Self::Drained)
    }

    fn is_drained(&self) -> bool {
        matches!(*self, Self::Drained)
    }
}

mod state {
    use super::*;

    #[allow(unreachable_pub)] // fuzzing only
    #[derive(Clone)]
    pub struct Handshake {
        /// Whether the remote CID has been set by the peer yet
        ///
        /// Always set for servers
        pub(super) rem_cid_set: bool,
        /// Stateless retry token received in the first Initial by a server.
        ///
        /// Must be present in every Initial. Always empty for clients.
        pub(super) expected_token: Bytes,
        /// First cryptographic message
        ///
        /// Only set for clients
        pub(super) client_hello: Option<Bytes>,
    }

    #[allow(unreachable_pub)] // fuzzing only
    #[derive(Clone)]
    pub struct Closed {
        pub(super) reason: Close,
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

/// Perform key updates this many packets before the AEAD confidentiality limit.
///
/// Chosen arbitrarily, intended to be large enough to prevent spurious connection loss.
const KEY_UPDATE_MARGIN: u64 = 10_000;

#[derive(Default)]
struct SentFrames {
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
    fn is_empty(&self, streams: &StreamsState) -> bool {
        self.largest_acked.is_none()
            && self.stream_frames.is_empty()
            && self.retransmits.is_empty(streams)
            && !self.non_retransmits
            && !self.requires_padding
    }
}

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
