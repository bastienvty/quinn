//! Connection statistics

use crate::{
    Duration,
    connection::{PathDataState, PathState},
    frame::FrameType,
};

/// Statistics about UDP datagrams transmitted or received on a connection
///
/// All QUIC packets are carried by UDP datagrams. Hence, these statistics cover all traffic on a connection.
#[derive(Default, Debug, Copy, Clone)]
#[non_exhaustive]
pub struct UdpStats {
    /// The amount of UDP datagrams observed
    pub datagrams: u64,
    /// The total amount of bytes which have been transferred inside UDP datagrams
    pub bytes: u64,
    /// The amount of I/O operations executed
    ///
    /// Can be less than `datagrams` when GSO, GRO, and/or batched system calls are in use.
    pub ios: u64,
}

impl UdpStats {
    pub(crate) fn on_sent(&mut self, datagrams: u64, bytes: usize) {
        self.datagrams += datagrams;
        self.bytes += bytes as u64;
        self.ios += 1;
    }
}

/// Number of frames transmitted or received of each frame type
#[derive(Default, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[allow(missing_docs)]
pub struct FrameStats {
    pub ping: u64,
    pub acks: u64,
    pub path_acks: u64,
    pub reset_stream: u64,
    pub stop_sending: u64,
    pub crypto: u64,
    pub new_token: u64,
    pub stream: u64,
    pub max_data: u64,
    pub max_stream_data: u64,
    pub max_streams_bidi: u64,
    pub max_streams_uni: u64,
    pub data_blocked: u64,
    pub stream_data_blocked: u64,
    pub streams_blocked_bidi: u64,
    pub streams_blocked_uni: u64,
    pub new_connection_id: u64,
    pub path_new_connection_id: u64,
    pub retire_connection_id: u64,
    pub path_retire_connection_id: u64,
    pub path_challenge: u64,
    pub path_response: u64,
    pub connection_close: u64,
    pub handshake_done: u8,
    pub datagram: u64,
    pub ack_frequency: u64,
    pub immediate_ack: u64,
    pub path_abandon: u64,
    pub path_status_available: u64,
    pub path_status_backup: u64,
    pub max_path_id: u64,
    pub paths_blocked: u64,
    pub path_cids_blocked: u64,
}

impl FrameStats {
    pub(crate) fn record(&mut self, ty: FrameType) {
        use FrameType::*;
        macro_rules! inc {
            ($field_name: ident) => {{ self.$field_name = self.$field_name.saturating_add(1) }};
        }
        match ty {
            Padding => {}
            Ping => inc!(ping),
            Ack | AckEcn => inc!(acks),
            PathAck | PathAckEcn => inc!(path_acks),
            ResetStream => inc!(reset_stream),
            StopSending => inc!(stop_sending),
            Crypto => inc!(crypto),
            NewToken => inc!(new_token),
            Stream(_) => inc!(stream),
            MaxData => inc!(max_data),
            MaxStreamData => inc!(max_stream_data),
            MaxStreamsBidi => inc!(max_streams_bidi),
            MaxStreamsUni => inc!(max_streams_uni),
            DataBlocked => inc!(data_blocked),
            StreamDataBlocked => inc!(stream_data_blocked),
            StreamsBlockedUni => inc!(streams_blocked_uni),
            StreamsBlockedBidi => inc!(streams_blocked_bidi),
            NewConnectionId => inc!(new_connection_id),
            PathNewConnectionId => inc!(path_new_connection_id),
            RetireConnectionId => inc!(retire_connection_id),
            PathRetireConnectionId => inc!(path_retire_connection_id),
            PathChallenge => inc!(path_challenge),
            PathResponse => inc!(path_response),
            ConnectionClose | ApplicationClose => inc!(connection_close),
            Datagram(_) => inc!(datagram),
            AckFrequency => inc!(ack_frequency),
            ImmediateAck => inc!(immediate_ack),
            HandshakeDone => inc!(handshake_done),
            PathAbandon => inc!(path_abandon),
            PathStatusAvailable => inc!(path_status_available),
            PathStatusBackup => inc!(path_status_backup),
            MaxPathId => inc!(max_path_id),
            PathsBlocked => inc!(paths_blocked),
            PathCidsBlocked => inc!(path_cids_blocked),
        };
    }
}

impl std::fmt::Debug for FrameStats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameStats")
            .field("ACK", &self.acks)
            .field("PATH_ACK", &self.path_acks)
            .field("ACK_FREQUENCY", &self.ack_frequency)
            .field("CONNECTION_CLOSE", &self.connection_close)
            .field("CRYPTO", &self.crypto)
            .field("DATA_BLOCKED", &self.data_blocked)
            .field("DATAGRAM", &self.datagram)
            .field("HANDSHAKE_DONE", &self.handshake_done)
            .field("IMMEDIATE_ACK", &self.immediate_ack)
            .field("MAX_DATA", &self.max_data)
            .field("MAX_STREAM_DATA", &self.max_stream_data)
            .field("MAX_STREAMS_BIDI", &self.max_streams_bidi)
            .field("MAX_STREAMS_UNI", &self.max_streams_uni)
            .field("NEW_CONNECTION_ID", &self.new_connection_id)
            .field("PATH_NEW_CONNECTION_ID", &self.path_new_connection_id)
            .field("NEW_TOKEN", &self.new_token)
            .field("PATH_CHALLENGE", &self.path_challenge)
            .field("PATH_RESPONSE", &self.path_response)
            .field("PING", &self.ping)
            .field("RESET_STREAM", &self.reset_stream)
            .field("RETIRE_CONNECTION_ID", &self.retire_connection_id)
            .field("PATH_RETIRE_CONNECTION_ID", &self.path_retire_connection_id)
            .field("STREAM_DATA_BLOCKED", &self.stream_data_blocked)
            .field("STREAMS_BLOCKED_BIDI", &self.streams_blocked_bidi)
            .field("STREAMS_BLOCKED_UNI", &self.streams_blocked_uni)
            .field("STOP_SENDING", &self.stop_sending)
            .field("STREAM", &self.stream)
            .field("PATH_ABANDON", &self.path_abandon)
            .field("PATH_STATUS_AVAILABLE", &self.path_status_available)
            .field("PATH_STATUS_BACKUP", &self.path_status_backup)
            .field("MAX_PATH_ID", &self.max_path_id)
            .field("PATHS_BLOCKED", &self.paths_blocked)
            .field("PATH_CIDS_BLOCKED", &self.path_cids_blocked)
            .finish()
    }
}

#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeliveryRateStats {
    /// The current delivery rate of the connection
    pub rate: u64,
    /// Whether the connection is application limited
    pub app_limited: bool,
    /// Total number of bytes delivered on this path
    pub total_delivered: u64,
    /// Total number of bytes lost on this path
    pub total_lost: u64,
    /// The amount of bytes delivered in the current round of acknowledgments
    pub round_delivered: u64,
    /// The amount of bytes lost in the current round
    pub round_lost: u64,
    /// The number of bytes in flight at the time of the last acknowledged packet
    pub tx_in_flight: u64,
}

/// Statistics related to a transmission path
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathStats {
    /// Current best estimate of this connection's latency (round-trip-time)
    pub rtt: Duration,
    /// Current congestion window of the connection
    pub cwnd: u64,
    /// Congestion events on the connection
    pub congestion_events: u64,
    /// Whether the path is currently congested
    pub congested: bool,
    /// The amount of packets lost on this path
    pub lost_packets: u64,
    /// The amount of bytes lost on this path
    pub lost_bytes: u64,
    /// The amount of packets sent on this path
    pub sent_packets: u64,
    /// The amount of bytes sent on this path
    pub sent_bytes: u64,
    /// The amount of packets received on this path
    pub received_packets: u64,
    /// The amount of bytes received on this path
    pub received_bytes: u64,
    /// The amount of PLPMTUD probe packets sent on this path (also counted by `sent_packets`)
    pub sent_plpmtud_probes: u64,
    /// The amount of PLPMTUD probe packets lost on this path (ignored by `lost_packets` and
    /// `lost_bytes`)
    pub lost_plpmtud_probes: u64,
    /// The number of times a black hole was detected in the path
    pub black_holes_detected: u64,
    /// Largest UDP payload size the path currently supports
    pub current_mtu: u16,
    /// Delivery rate statistics for this path
    pub delivery_stats: DeliveryRateStats,
    /// Current pacing rate returned by the CCA in bytes/s
    pub pacing_rate: u64,
    /// Statistics about frames transmitted on a connection
    pub frame_tx: FrameStats,
    /// Statistics about frames received on a connection
    pub frame_rx: FrameStats,
}

impl From<&PathState> for PathStats {
    fn from(state: &PathState) -> Self {
        let mut stats = state.stats;
        if let PathDataState::Active(data) = &state.data {
            let rtt = data.rtt.get();
            stats.rtt = rtt;
            stats.congested = data.congested;
            stats.cwnd = data.congestion.window();
            stats.current_mtu = data.current_mtu();
            stats.pacing_rate = data.congestion.pacing_rate(rtt);

            let rs = &data.rate_sampler;
            stats.delivery_stats = DeliveryRateStats {
                rate: rs.delivery_rate(),
                app_limited: rs.is_app_limited(),
                total_delivered: rs.total_delivered(),
                total_lost: rs.total_lost(),
                round_delivered: rs.round_delivered(),
                round_lost: rs.round_lost(),
                tx_in_flight: rs.tx_in_flight(),
            };
        }
        stats
    }
}

/// Connection statistics
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct ConnectionStats {
    /// Statistics about UDP datagrams transmitted on a connection
    pub udp_tx: UdpStats,
    /// Statistics about UDP datagrams received on a connection
    pub udp_rx: UdpStats,
    /// Statistics about currently queued datagrams
    pub queued_datagrams: usize,
    /// Statistics about currently queued datagrams bytes
    pub queued_datagrams_bytes: usize,
    /// Statistics about currently queued streams
    // pub queued_streams: FxHashMap<StreamId, usize>,
    pub queued_streams: usize,
    /// Statistics about currently queued streams bytes
    pub queued_streams_bytes: usize,
}
