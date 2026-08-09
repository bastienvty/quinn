use std::{fmt, io, iter::once, mem, net::SocketAddr};

use either::Either;
use thiserror::Error;

use super::{
    ArrayRangeSet, ConnectionError, PathStats,
    spaces::{PacketNumberSpace, PacketSpace, SentPacket},
};
use crate::{
    ConnectionId, Duration, Instant, PathConfig, TransportErrorCode, VarInt,
    cid_queue::CidQueue,
    coding,
    congestion::Controller,
    connection::{
        cid_state::CidState,
        timer::{TimerTable, TrafficTimer},
    },
    token::ResetToken,
};

#[cfg(feature = "recv-ts")]
use crate::connection::ack_recv_timestamp::AckTimestampBuilder;

mod congestion;
pub use congestion::RttEstimator;

mod data;
pub use data::PathStatusType;
pub(super) use data::{PathData, PathDataState};

mod delivery_rate;
pub(super) use delivery_rate::PacketState;
pub use delivery_rate::RateSampler;

/// Access to a single active path of a connection
///
/// Obtained from [`Connection::path`], which fails while the path is not, or is no
/// longer, active. A `Path` is proof that the path is active for as long as it is held:
/// it borrows the connection exclusively, so the path cannot be invalidated under it.
///
/// [`Connection::path`]: crate::Connection::path
pub struct Path<'a> {
    pub(super) id: PathId,
    pub(super) state: &'a mut PathState,
    pub(super) space: &'a mut PacketSpace,
    pub(super) timers: &'a mut TimerTable,
}

impl<'a> Path<'a> {
    /// Returns the current [`PathStatusType`] of the path
    pub fn status(&self) -> PathStatusType {
        self.data().path_status.local_status()
    }

    /// Sets the current [`PathStatusType`] of the path, returning the previous status
    ///
    /// Should never be called if multipath is not enabled.
    pub fn set_status(&mut self, now: Instant, status: PathStatusType) -> PathStatusType {
        use PathStatusType::*;
        let prev_status = self.data_mut().path_status.set_local_status(status);
        self.space.pending.path_status_updates.insert(self.id);
        match (prev_status, status) {
            (Available, Backup) => self.timers.stop_traffic(self.id),
            (Backup, Available) => {
                self.timers.set_or_stop(
                    (self.id, TrafficTimer::KeepAlive),
                    self.data().config.keep_alive_interval.map(|ka| now + ka),
                );
                self.timers.set_or_stop(
                    (self.id, TrafficTimer::Idle),
                    self.data().config.max_idle_timeout.map(|it| now + it),
                );
                self.timers.set_or_stop(
                    (self.id, TrafficTimer::MtuProbe),
                    self.data().mtud.next_probe_at(now),
                );
                self.timers.set_or_stop(
                    (self.id, TrafficTimer::BlackHoleDetection),
                    self.data().mtud.black_hole_detection_timeout(),
                );
            }
            _ => {}
        }
        prev_status
    }

    /// Returns the current remote [`PathStatusType`] of the path
    pub fn remote_status(&self) -> Option<PathStatusType> {
        self.data().path_status.remote_status()
    }

    /// The [`PathConfig`] currently in effect for this path
    pub fn config(&self) -> &PathConfig {
        &self.data().config
    }

    /// Queue a PING frame for transmission on this path
    pub fn ping(&mut self) {
        self.state.pns.ping_pending = true;
    }

    /// Returns the DSCP value of the path
    pub fn dscp(&self) -> Option<u8> {
        self.data().dscp
    }

    /// Sets the DSCP value of the path
    pub fn set_dscp(&mut self, dscp: u8) {
        self.data_mut().dscp.replace(dscp);
    }

    /// The peer's UDP address for the path
    pub fn remote_address(&self) -> SocketAddr {
        self.data().addresses.remote
    }

    /// The local UDP address used by the path
    pub fn local_address(&self) -> SocketAddr {
        self.data().addresses.local
    }

    /// Sets the local address of a path
    ///
    /// The caller is responsible for ensuring that `local` is a valid address on the host (e.g. by
    /// binding a UDP socket to it first).
    pub fn set_local_address(&mut self, local: SocketAddr) {
        self.data_mut().addresses.local = local;
    }

    /// Current best estimate of this path's latency (round-trip time)
    pub fn rtt(&self) -> Duration {
        self.data().rtt.get()
    }

    /// Current state of this path's congestion controller, for debugging purposes
    pub fn congestion_state(&self) -> &dyn Controller {
        self.data().congestion.as_ref()
    }

    /// Returns statistics for this path
    pub fn stats(&self) -> PathStats {
        self.state.stats
    }

    /// Resets path-specific settings
    ///
    /// This will force-reset several subsystems related to a specific network path.
    /// Currently this is the congestion controller, round-trip estimator, and the MTU
    /// discovery.
    ///
    /// This is useful when it is known the underlying network path has changed and the old
    /// state of these subsystems is no longer valid or optimal. In this case it might be
    /// faster or reduce loss to settle on optimal values by restarting from the initial
    /// configuration in the [`TransportConfig`].
    pub fn reset(&mut self, now: Instant) {
        let id = self.id;
        self.data_mut().reset(now, id);
    }

    // The unwraps are safe: `Connection::path` only constructs `Path` for active paths
    fn data(&self) -> &PathData {
        self.state.data.active().unwrap()
    }

    fn data_mut(&mut self) -> &mut PathData {
        self.state.data.active_mut().unwrap()
    }
}

/// A unique identifier for a network path
///
/// `PathId` values cannot be constructed directly. They are obtained from the API, e.g. via
/// [`PathId::INITIAL`], [`Connection::iter_paths()`], or path-related events.
///
/// [`Connection::iter_paths()`]: crate::Connection::iter_paths
#[derive(Debug, Default, Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct PathId(pub(crate) u32);

impl PathId {
    /// Initial PathId, the only one used if MPQUIC is not enabled.
    pub const INITIAL: Self = Self(0);
    /// The maximum value for a PathId
    #[cfg(test)]
    pub(crate) const MAX: Self = Self(u32::MAX);

    pub(crate) fn size(self) -> usize {
        VarInt::size(self.0.into())
    }

    /// Get the next [`PathId`], or `None` if already at [`u32::MAX`]
    pub(crate) fn next(&self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

impl std::fmt::Display for PathId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::hash::Hash for PathId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u32(self.0);
    }
}

impl identity_hash::IdentityHashable for PathId {}

impl coding::Encodable for PathId {
    fn encode<B: bytes::BufMut>(&self, buf: &mut B) {
        VarInt::from_u32(self.0).encode(buf);
    }
}

impl coding::Decodable for PathId {
    fn decode<B: bytes::Buf>(buf: &mut B) -> coding::Result<Self> {
        // https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath#section-2.1-5
        let val = VarInt::decode(buf)?;
        let raw = u32::try_from(val.0).map_err(|_| coding::UnexpectedEnd)?;
        Ok(Self(raw))
    }
}

impl From<PathId> for u32 {
    fn from(path_id: PathId) -> Self {
        path_id.0
    }
}

/// State associated with a single logical path in a QUIC connection
///
/// Each path tracks its own connection ID pair, packet number spaces and
/// network-level data. There is one `PathState` per entry in [`PathMap`].
pub(super) struct PathState {
    /// State of locally generated connection IDs for this path
    pub(super) local_cid: CidState,
    /// Queue of remote connection IDs available for use on this path
    pub(super) rem_cid: CidQueue,
    /// Application Data packet number space (PNS) active on this path
    pub(super) pns: PacketNumberSpace,
    /// Network-level state of this path
    pub(super) data: PathDataState,
    /// Previous path data retained during a connection migration
    pub(super) prev: Option<(ConnectionId, PathData)>,
    /// Whether the most recently received packet had an ECN codepoint set for this path
    pub(super) receiving_ecn: bool,
    /// Whether this path's idle timer should be reset the next time an ack-eliciting packet is sent on it
    ///
    /// Set when a packet is received and processed on this path, then taken when the next
    /// ack-eliciting packet is sent, so the timer restarts at most once per received packet.
    pub(super) permit_idle_reset: bool,
    /// Incremented every time we see a new path
    ///
    /// Stored separately from `path.generation` to account for aborted migrations
    pub(super) migration_counter: u64,
    /// Reset tokens per-path for stateless reset detection
    ///
    /// Only one token is stored per path ID as only one active CID is supported per path.
    /// As soon as a new CID becomes active through rotation or retirement, the previously used
    /// CID is automatically retired.
    stateless_reset_token: Option<ResetToken>,
    pub(super) stats: PathStats,
}

impl PathState {
    pub(super) fn new(
        local_cid: CidState,
        rem_cid: CidQueue,
        pns: PacketNumberSpace,
        data: Option<PathData>,
    ) -> Self {
        Self {
            local_cid,
            rem_cid,
            pns,
            data: match data {
                Some(data) => PathDataState::Active(data),
                None => PathDataState::Pending,
            },
            prev: None,
            receiving_ecn: false,
            permit_idle_reset: true,
            migration_counter: 0,
            stateless_reset_token: None,
            stats: PathStats::default(),
        }
    }

    /// Update counters to account for a packet becoming acknowledged, lost, or abandoned
    pub(super) fn remove_in_flight(&mut self, packet: &SentPacket) {
        // Visit known paths from newest to oldest to find the one `pn` was sent on
        if let PathDataState::Active(data) = &mut self.data {
            if data.remove_in_flight(packet) {
                return;
            }
        }
        if let Some((_, prev_data)) = &mut self.prev {
            prev_data.remove_in_flight(packet);
        }
    }

    /// Returns `true` if this path has been fully initialised with network-level data
    pub(super) fn is_active(&self) -> bool {
        matches!(self.data, PathDataState::Active(_))
    }

    /// Increment the migration counter and return the new value
    pub(super) fn new_migration(&mut self) -> u64 {
        self.migration_counter = self.migration_counter.wrapping_add(1);
        self.migration_counter
    }

    /// Returns the stateless reset token for this path, if any
    pub(super) fn token(&self) -> Option<ResetToken> {
        self.stateless_reset_token
    }

    /// Sets the stateless reset token for this path, replacing any previously stored token
    pub(super) fn new_token(&mut self, token: ResetToken) {
        self.stateless_reset_token.replace(token);
    }
}

impl fmt::Debug for PathState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PathState")
            .field("data", &self.data)
            .finish_non_exhaustive()
    }
}

pub(super) enum PathMap<T> {
    Single(T),
    Multi { inner: Vec<Option<T>>, len: usize },
}

impl<T: Default> Default for PathMap<T> {
    fn default() -> Self {
        Self::Single(T::default())
    }
}

impl<T> PathMap<T> {
    pub(super) fn new(max_path_id: PathId) -> Self {
        Self::Multi {
            inner: Vec::with_capacity(max_path_id.0 as usize + 1),
            len: 0,
        }
    }

    pub(super) fn get(&self, id: PathId) -> Option<&T> {
        match self {
            Self::Single(value) => {
                if id == PathId::INITIAL {
                    Some(value)
                } else {
                    None
                }
            }
            Self::Multi { inner, .. } => inner.get(id.0 as usize)?.as_ref(),
        }
    }

    pub(super) fn get_mut(&mut self, id: PathId) -> Option<&mut T> {
        match self {
            Self::Single(value) => {
                if id == PathId::INITIAL {
                    Some(value)
                } else {
                    None
                }
            }
            Self::Multi { inner, .. } => inner.get_mut(id.0 as usize)?.as_mut(),
        }
    }

    pub(super) fn reserve(&mut self, max_path_id: PathId) {
        if let Self::Multi { inner, .. } = self {
            inner.reserve_exact(max_path_id.0 as usize + 1 - inner.len());
        }
    }

    pub(super) fn insert(&mut self, id: PathId, value: T) {
        if let Self::Multi { inner, len } = self {
            let idx = id.0 as usize;
            if idx >= inner.len() {
                inner.resize_with(idx + 1, || None);
            }
            if inner[idx].is_none() {
                *len += 1;
            }
            inner[idx] = Some(value);
        }
    }

    pub(super) fn remove(&mut self, id: PathId) -> Option<T> {
        if let Self::Multi { inner, len } = self {
            let idx = id.0 as usize;
            if idx >= inner.len() {
                return None;
            }
            let removed = inner[idx].take();
            if removed.is_some() {
                *len -= 1;
            }
            removed
        } else {
            None
        }
    }

    pub(super) fn contains_key(&self, id: PathId) -> bool {
        self.get(id).is_some()
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = PathId> + '_ {
        match self {
            Self::Single(_) => Either::Left(once(PathId::INITIAL)),
            Self::Multi { inner, .. } => Either::Right(
                inner
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, value)| value.as_ref().map(|_| PathId(idx as u32))),
            ),
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (PathId, &T)> {
        match self {
            Self::Single(t) => Either::Left(once((PathId::INITIAL, t))),
            Self::Multi { inner, .. } => Either::Right(
                inner
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, value)| value.as_ref().map(|v| (PathId(idx as u32), v))),
            ),
        }
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = (PathId, &mut T)> {
        match self {
            Self::Single(t) => Either::Left(once((PathId::INITIAL, t))),
            Self::Multi { inner, .. } => Either::Right(
                inner
                    .iter_mut()
                    .enumerate()
                    .filter_map(|(idx, value)| value.as_mut().map(|v| (PathId(idx as u32), v))),
            ),
        }
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &T> {
        match self {
            Self::Single(t) => Either::Left(once(t)),
            Self::Multi { inner, .. } => Either::Right(inner.iter().filter_map(|v| v.as_ref())),
        }
    }

    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        match self {
            Self::Single(t) => Either::Left(once(t)),
            Self::Multi { inner, .. } => Either::Right(inner.iter_mut().filter_map(|v| v.as_mut())),
        }
    }

    pub(super) fn first(&self) -> Option<(PathId, &T)> {
        self.iter().next()
    }

    pub(super) fn promote(&mut self, max_path_id: PathId) {
        if let Self::Single(_) = self {
            let Self::Single(value) = mem::replace(
                self,
                Self::Multi {
                    inner: Vec::with_capacity(max_path_id.0 as usize + 1),
                    len: 0,
                },
            ) else {
                return;
            };
            if let Self::Multi { inner, len } = self {
                inner.push(Some(value));
                *len = 1;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multi { len, .. } => *len,
        }
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T> FromIterator<(PathId, T)> for PathMap<T> {
    fn from_iter<I: IntoIterator<Item = (PathId, T)>>(iter: I) -> Self {
        let mut map = Self::new(PathId::INITIAL);
        for (id, value) in iter {
            map.insert(id, value);
        }
        map
    }
}

impl<T: fmt::Debug> fmt::Debug for PathMap<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_map().entries(self.iter()).finish()
    }
}

/// The set of abandoned paths.
///
/// Implementation based on ArrayRangeSet to share more code. The memory space is
/// proportional to the number of concurrently open paths allowed. So does not grow
/// unbounded.
#[derive(Debug, Default)]
pub(super) struct AbandonedPaths(ArrayRangeSet<ABANDONED_PATH_INLINE_RANGES, u32>);

/// Size of the stack-allocated array in the [`ArrayRangeSet`].
///
/// A range is 2 u32's, so this is 16 * (4 + 4) = 128 bytes. A good size for inline data,
/// with plenty of ranges for common multipath use.
const ABANDONED_PATH_INLINE_RANGES: usize = 16;

impl AbandonedPaths {
    /// The number of abandoned paths.
    #[cfg(test)]
    pub(super) fn len(&self) -> u32 {
        self.0.elts_count()
    }

    /// The largest abandoned path.
    #[cfg(test)]
    pub(super) fn max(&self) -> Option<PathId> {
        self.0.max().map(PathId)
    }

    /// Whether the path is already abandoned.
    pub(super) fn contains(&self, val: &PathId) -> bool {
        self.0.contains(val.0)
    }

    /// Adds another abandoned path.
    pub(super) fn insert(&mut self, val: PathId) {
        self.0.insert_one(val.0);
    }
}

/// Application events about paths
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum PathEvent {
    /// CIDs for a path have been received and the path can now be used
    ///
    /// This event is emitted when the first CID for a path is received from the peer,
    /// indicating that the path is ready to be opened.
    Issued {
        /// Which path has been issued
        id: PathId,
    },
    /// Server received a path opening request from a client
    Opened {
        /// Which path has been opened
        id: PathId,
        /// The local address on which the path has been opened
        addr: SocketAddr,
    },
    /// A new path has been opened
    Validated {
        /// Which path is now open
        id: PathId,
    },
    /// A path has been closed
    Closed {
        /// Which path has been closed
        id: PathId,
        /// Error code supplied by the peer
        error_code: TransportErrorCode,
    },
    /// Path was closed locally
    LocallyClosed {
        /// Path for which the error occurred
        id: PathId,
        /// The error that occurred
        error: PathError,
    },
    /// All remaining state for a path has been removed
    ///
    /// The [`PathEvent::Closed`] would have been emitted for this path earlier.
    Abandoned {
        /// Which path had its state dropped
        id: PathId,
        /// The final path stats, they are no longer available via [`Connection::stats`]
        ///
        /// [`Connection::stats`]: super::Connection::stats
        path_stats: Box<PathStats>,
    },
    /// The remote changed the status of the path
    ///
    /// The local status is not changed because of this event. It is up to the application
    /// to update the local status, which is used for packet scheduling, when the remote
    /// changes the status.
    RemoteStatus {
        /// Path which has changed status
        id: PathId,
        /// The new status set by the remote
        status: PathStatusType,
    },
    /// The peer tried to open a new path but was blocked because the max path ID
    /// supported by the endpoint was reached
    ///
    /// This event is only emitted on the server side, as only clients can open new paths.
    Blocked {
        /// The current max path ID supported by the endpoint
        max_path_id: PathId,
    },
    /// Path has been migrated
    Migrated {
        /// The previous address from which the path has been migrated
        prev_addr: SocketAddr,
        /// The new address to which the path has been migrated
        addr: SocketAddr,
    },
    /// No packet was received on this path within its configured `max_idle_timeout`
    ///
    /// The connection itself is unaffected. The application decides whether to fail over, for
    /// example by demoting the path to backup or closing it.
    IdleTimeout {
        /// The path that went idle
        id: PathId,
    },
    /// A path was failed because the peer became unreachable on it
    ///
    /// Raised once the path goes quiet under probing, from an idle timeout or repeated PTOs, so
    /// selection routes away from it. A later acknowledgement recovers the path silently.
    Unreachable {
        /// The path that became unreachable
        id: PathId,
    },
}

/// Errors that might trigger a path being closed
#[derive(Error, Debug, PartialEq, Eq, Clone)]
pub enum PathError {
    /// The extension was not negotiated with the peer
    #[error("multipath not negotiated")]
    MultipathNotNegotiated,
    /// PATH_STATUS frame has invalid sequence number
    #[error("invalid sequence number")]
    InvalidSequenceNumber,
    /// Paths can only be opened client-side
    #[error("server not allowed")]
    ServerNotAllowed,
    /// Current limits do not allow us to open more paths
    #[error("max path ID reached")]
    MaxPathIdReached(MaxPathIdError),
    /// No remote CIDs avaiable to open a new path
    #[error("no remote CIDs available")]
    RemoteCidsExhausted,
    /// The path validation failed
    #[error("validation failed")]
    ValidationFailed,
    /// The path closure failed
    #[error("abandon failed")]
    AbandonFailed,
    /// The connection was closed while trying to open a path
    #[error("connection lost")]
    ConnectionLost(#[from] ConnectionError),
    /// An I/O error occurred
    #[error("I/O error: {0:?}")]
    Io(io::ErrorKind),
    /// The path does not exist or was closed
    #[error("not found")]
    NotFound,
    /// The path is pending validation, or has not yet begin its opening
    #[error("pending")]
    Pending,
    /// The peer has disabled active migration to its handshake address
    #[error("active migration disabled")]
    ActiveMigrationDisabled,
    /// The handshake has not been confirmed yet
    #[error("handshake unconfirmed")]
    HandshakeUnconfirmed,
    /// The [`PathId`] space has been exhausted ([`u32::MAX`] reached)
    #[error("maximum number of paths reached")]
    MaxPaths,
    /// The path was closed or is in the process of being closed
    #[error(transparent)]
    Close(#[from] ClosePathError),
}

/// Errors triggered when the max path ID is reached
///
/// Indicates whether the local, remote or both max path IDs were reached.
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum MaxPathIdError {
    /// The local max path ID was reached
    #[error("local max path ID reached")]
    Local,
    /// The remote max path ID was reached
    #[error("remote max path ID reached")]
    Remote,
    /// Both max path IDs were reached
    #[error("both max path IDs reached")]
    Both,
}

impl MaxPathIdError {
    pub(crate) fn compare(path_id: PathId, local_max: PathId, rem_max: PathId) -> Self {
        if path_id > local_max && path_id > rem_max {
            Self::Both
        } else if path_id > local_max {
            Self::Local
        } else {
            debug_assert!(path_id > rem_max);
            Self::Remote
        }
    }
}

/// Errors triggered when abandoning a path
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum ClosePathError {
    /// The path is already closed or was never opened
    #[error("path already closed")]
    AlreadyClosed,
    /// This is the last path, which can not be abandoned
    #[error("last path")]
    LastPath,
}

#[test]
fn abandoned_paths() {
    let mut t = AbandonedPaths::default();

    t.insert(PathId(0));
    t.insert(PathId(1));
    assert_eq!(t.len(), 2);
    assert_eq!(t.0.len(), 1); // 2 elements compacted into one range
    assert!(t.contains(&PathId(0)));
    assert!(t.contains(&PathId(1)));
    assert!(!t.contains(&PathId(2)));
    assert!(!t.contains(&PathId(3)));
    assert_eq!(t.max(), Some(PathId(1)));

    t.insert(PathId(3));
    assert_eq!(t.len(), 3);
    assert_eq!(t.0.len(), 2); // 3 elements compacted into 2 ranges
    assert!(t.contains(&PathId(0)));
    assert!(t.contains(&PathId(1)));
    assert!(!t.contains(&PathId(2)));
    assert!(t.contains(&PathId(3)));
    assert_eq!(t.max(), Some(PathId(3)));

    t.insert(PathId(2));
    assert_eq!(t.len(), 4);
    assert_eq!(t.0.len(), 1); // 4 elements compacted into 1 range
    assert!(t.contains(&PathId(0)));
    assert!(t.contains(&PathId(1)));
    assert!(t.contains(&PathId(2)));
    assert!(t.contains(&PathId(3)));
    assert_eq!(t.max(), Some(PathId(3)));
}
