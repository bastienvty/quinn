use std::{
    fmt,
    future::Future,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use proto::{
    ClosePathError, ConnectionError, PathConfig, PathError, PathId, PathStats, PathStatusType,
    TransportErrorCode, congestion::Controller,
};
use tokio::sync::oneshot;

use crate::connection::ConnectionRef;

/// Future produced by [`Connection::open_path`](crate::Connection::open_path)
///
/// Resolves to a [`Path`] once the path has been validated by the peer, or to a
/// [`PathError`] if validation fails or the connection is lost.
pub struct PendingPath {
    pub(crate) conn: ConnectionRef,
    pub(crate) path_id: PathId,
    pub(crate) validation_rx: oneshot::Receiver<Result<(), PathError>>,
}

impl Future for PendingPath {
    type Output = Result<Path, PathError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.validation_rx).poll(cx) {
            Poll::Ready(Ok(Ok(()))) => {
                // Path was successfully validated
                Poll::Ready(Ok(Path {
                    id: self.path_id,
                    conn: self.conn.clone(),
                }))
            }
            Poll::Ready(Ok(Err(e))) => {
                // Path validation failed
                Poll::Ready(Err(e))
            }
            Poll::Ready(Err(_)) => {
                // Channel was dropped - connection must have been closed
                Poll::Ready(Err(PathError::ConnectionLost(
                    ConnectionError::LocallyClosed,
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// A validated and active path in a multipath QUIC connection
///
/// Obtained by awaiting a [`PendingPath`] returned from
/// [`Connection::open_path`](crate::Connection::open_path), or from a
/// [`PathEvent::Opened`](proto::PathEvent) on the peer side.
///
/// Provides per-path operations such as sending datagrams, querying statistics, and
/// controlling path status. The path remains active until explicitly closed via [`close`](Self::close)
/// or the connection is lost.
#[derive(Debug, Clone)]
pub struct Path {
    /// The unique identifier for this path.
    pub(crate) id: PathId,
    pub(crate) conn: ConnectionRef,
}

impl PartialEq for Path {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for Path {}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "path {}", self.id)
    }
}

impl Path {
    /// The [`PathId`] of this path.
    pub fn id(&self) -> PathId {
        self.id
    }

    /// The current local [`PathStatusType`] of this path.
    pub fn status(&self) -> Result<PathStatusType, PathError> {
        let mut state = self.conn.state.lock("path_status");
        let path = state.inner.path(self.id)?;
        Ok(path.status())
    }

    /// Set the current local [`PathStatusType`] of this path.
    ///
    /// Returns the previous status on success.
    pub fn set_status(&self, status: PathStatusType) -> Result<PathStatusType, PathError> {
        let mut state = self.conn.state.lock("set_path_status");
        let now = state.runtime.now();
        let mut path = state.inner.path(self.id)?;
        let status = path.set_status(now, status);
        state.wake();
        Ok(status)
    }

    /// The current remote [`PathStatusType`] of this path.
    pub fn remote_status(&self) -> Result<Option<PathStatusType>, PathError> {
        let mut state = self.conn.state.lock("remote_path_status");
        let path = state.inner.path(self.id)?;
        Ok(path.remote_status())
    }

    /// Apply a new [`PathConfig`] to this path and restart its path-specific subsystems
    ///
    /// Replaces the [`PathConfig`] currently in effect for this path and resets its congestion
    /// controller, round-trip estimator, and MTU discovery using the new values. See
    /// [`Connection::reconfigure_path`] for the full semantics.
    ///
    /// [`Connection::reconfigure_path`]: proto::Connection::reconfigure_path
    pub fn reconfigure(&self, config: PathConfig) -> Result<(), PathError> {
        let mut state = self.conn.state.lock("reconfigure_path");
        let now = state.runtime.now();
        state.inner.path(self.id)?;
        state.inner.reconfigure_path(now, self.id, config);
        Ok(())
    }

    /// A snapshot of the [`PathConfig`] currently in effect for this path
    ///
    /// The returned value is an owned copy, so mutating it has no effect on the path. Apply
    /// changes by passing it to [`Self::reconfigure`].
    pub fn config(&self) -> Result<PathConfig, PathError> {
        let mut state = self.conn.state.lock("get_config_path");
        let path = state.inner.path(self.id)?;
        Ok(path.config().clone())
    }

    /// Request that a PING frame be sent on this path
    pub fn ping(&self) -> Result<(), PathError> {
        let mut state = self.conn.state.lock("ping_path");
        if state.error.is_some() {
            return Ok(());
        }
        state.inner.path(self.id)?.ping();
        state.wake();
        Ok(())
    }

    /// Report that the local interface backing this path went down or came back up
    ///
    /// Call this from a local link-state source, for example an `rtnetlink` watcher, naming the
    /// path that runs over the affected interface. With `up` set to `false` the path fails over to
    /// other paths without being abandoned and stops being probed. With `up` set to `true` a path
    /// this previously downed returns to service directly. See
    /// [`Connection::set_path_link_up`] for the full semantics.
    ///
    /// [`Connection::set_path_link_up`]: proto::Connection::set_path_link_up
    pub fn set_link_up(&self, up: bool) -> Result<(), PathError> {
        let mut state = self.conn.state.lock("set_path_link_up");
        if state.error.is_some() {
            return Ok(());
        }
        // Surface a clear error if the path no longer exists.
        let _ = state.inner.path(self.id)?;
        let now = state.runtime.now();
        state.inner.set_path_link_up(now, self.id, up);
        state.wake();
        Ok(())
    }

    /// The DSCP value of this path, if any
    ///
    /// This is the value used for outgoing packets on this path. It is `None` if the
    /// application did not set one.
    pub fn dscp(&self) -> Result<Option<u8>, PathError> {
        let mut state = self.conn.state.lock("get_path_dscp");
        let path = state.inner.path(self.id)?;
        Ok(path.dscp())
    }

    /// Set the DSCP value for this path
    ///
    /// This will affect the DSCP value used for outgoing packets on this path.
    /// It will not affect the DSCP value of already-sent packets or the DSCP value
    /// used for other paths.
    pub fn set_dscp(&self, dscp: u8) -> Result<(), PathError> {
        let mut state = self.conn.state.lock("set_path_dscp");
        state.inner.path(self.id)?.set_dscp(dscp);
        Ok(())
    }

    /// The peer's UDP address for this path
    pub fn remote_address(&self) -> Result<SocketAddr, PathError> {
        let mut state = self.conn.state.lock("path_remote_address");
        let path = state.inner.path(self.id)?;
        Ok(path.remote_address())
    }

    /// The local UDP address used by this path
    pub fn local_address(&self) -> Result<SocketAddr, PathError> {
        let mut state = self.conn.state.lock("path_local_address");
        let path = state.inner.path(self.id)?;
        Ok(path.local_address())
    }

    /// Current best estimate of this path's latency (round-trip-time)
    pub fn rtt(&self) -> Result<Duration, PathError> {
        let mut state = self.conn.state.lock("path_rtt");
        let path = state.inner.path(self.id)?;
        Ok(path.rtt())
    }

    /// Returns statistics for this path
    pub fn stats(&self) -> Result<PathStats, PathError> {
        let mut state = self.conn.state.lock("path_stats");
        let path = state.inner.path(self.id)?;
        Ok(path.stats())
    }

    /// Current state of the congestion control algorithm for this path, for debugging purposes
    pub fn congestion_state(&self) -> Result<Box<dyn Controller>, PathError> {
        let mut state = self.conn.state.lock("path_congestion_state");
        let path = state.inner.path(self.id)?;
        Ok(path.congestion_state().clone_box())
    }

    /// Compute the maximum size of datagrams that may be passed on this path.
    ///
    /// See [`Connection::max_datagram_size()`] for details.
    ///
    /// [`Connection::max_datagram_size()`]: crate::Connection::max_datagram_size
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.conn
            .state
            .lock("max_datagram_size")
            .inner
            .datagrams()
            .max_size(Some(self.id))
    }

    /// Gracefully close this path
    ///
    /// This path is dropped from the candidate set of every steering group (see
    /// [`Connection::create_group`]). Send streams in a group left with no candidates are
    /// stopped once the path is dropped, because they no longer have any valid path to
    /// schedule on. Each such stream surfaces a [`StreamEvent::Stopped`] carrying the
    /// [`APPLICATION_ABANDON_PATH`] error code and subsequent writes fail with
    /// [`WriteError::Stopped`].
    ///
    /// Resolves once the closure has been acknowledged by the peer, yielding the error code
    /// that drove the closure. Fails with [`ClosePathError::LastPath`] if this is the only
    /// active path on the connection, or with [`ClosePathError::AlreadyClosed`] if the path
    /// was closed concurrently (for example by the peer) or if the connection was lost before
    /// the closure completed.
    ///
    /// [`Connection::create_group`]: crate::Connection::create_group
    /// [`StreamEvent::Stopped`]: proto::StreamEvent::Stopped
    /// [`APPLICATION_ABANDON_PATH`]: proto::TransportErrorCode::APPLICATION_ABANDON_PATH
    /// [`WriteError::Stopped`]: crate::WriteError::Stopped
    pub async fn close(self) -> Result<TransportErrorCode, ClosePathError> {
        let path_id = self.id;
        let (close_tx, close_rx) = oneshot::channel();

        // Scope the guard so it's dropped before the await below. An explicit
        // drop() is not enough: rustc's async drop-tracking keeps the binding
        // live across the await and makes the returned future `!Send`.
        {
            let mut state = self.conn.state.lock("close_path");
            let now = state.runtime.now();
            state.inner.close_path(now, path_id)?;
            state.wake();
            state.pending_path_closes.insert(path_id, close_tx);
        }

        close_rx.await.map_err(|_| ClosePathError::AlreadyClosed)?
    }
}
