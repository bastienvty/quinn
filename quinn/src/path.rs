use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use proto::{
    ClosePathError, ConnectionError, PathError, PathId, PathStats, PathStatusType,
    TransportErrorCode, congestion::Controller,
};
use tokio::sync::oneshot;

use crate::{
    SendDatagramError,
    connection::{ConnectionRef, SendDatagram},
};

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

impl Path {
    /// The [`PathId`] of this path.
    pub fn id(&self) -> PathId {
        self.id
    }

    /// The current local [`PathStatusType`] of this path.
    pub fn status(&self) -> Result<PathStatusType, ClosePathError> {
        self.conn
            .state
            .lock("path_status")
            .inner
            .path_status(self.id)
    }

    /// Set the current local [`PathStatusType`] of this path.
    ///
    /// Returns the previous status on success.
    pub fn set_status(&self, status: PathStatusType) -> Result<PathStatusType, ClosePathError> {
        let mut state = self.conn.state.lock("set_path_status");
        let status = state.inner.set_path_status(self.id, status);
        state.wake();
        status
    }

    /// The current remote [`PathStatusType`] of this path.
    pub fn remote_status(&self) -> Option<PathStatusType> {
        self.conn
            .state
            .lock("remote_path_status")
            .inner
            .remote_path_status(self.id)
    }

    /// Set the priority of this path.
    ///
    /// Returns the previous priority on success.
    pub fn set_priority(&self, priority: u8) -> Result<u8, ClosePathError> {
        self.conn
            .state
            .lock("set_path_priority")
            .inner
            .set_path_priority(self.id, priority)
    }

    /// Request that a PING frame be sent on this path
    pub fn ping(&self) {
        let mut state = self.conn.state.lock("ping_path");
        if state.error.is_some() {
            return;
        }
        state.inner.ping_on_path(self.id);
        state.wake();
    }

    /// The DSCP value of this path, if any
    ///
    /// This is the value that will be used for outgoing packets on this path.
    /// It may be `None` if the application did not specify a DSCP value or if
    /// the path has not yet been validated.
    ///
    /// If no DSCP value is set for this path, the connection-level DSCP value
    /// (if any) will be used instead.
    pub fn dscp(&self) -> Option<u8> {
        self.conn
            .state
            .lock("get_path_dscp")
            .inner
            .path_dscp(self.id)
    }

    /// Set the DSCP value for this path
    ///
    /// This will affect the DSCP value used for outgoing packets on this path.
    /// It will not affect the DSCP value of already-sent packets or the DSCP value
    /// used for other paths.
    pub fn set_dscp(&self, dscp: u8) -> Result<(), PathError> {
        self.conn
            .state
            .lock("set_path_dscp")
            .inner
            .set_path_dscp(self.id, dscp)
    }

    /// The peer's UDP address for this path
    pub fn remote_address(&self) -> Result<SocketAddr, PathError> {
        self.conn
            .state
            .lock("path_remote_address")
            .inner
            .remote_address(self.id)
    }

    /// The local UDP address used by this path
    pub fn local_address(&self) -> Result<SocketAddr, PathError> {
        self.conn
            .state
            .lock("path_local_address")
            .inner
            .local_address(self.id)
    }

    /// Current best estimate of this path's latency (round-trip-time)
    pub fn rtt(&self) -> Result<Duration, PathError> {
        self.conn.state.lock("path_rtt").inner.rtt(Some(self.id))
    }

    /// Returns statistics for this path
    pub fn stats(&self) -> Result<PathStats, PathError> {
        self.conn
            .state
            .lock("path_stats")
            .inner
            .path_stats(self.id)
            .ok_or_else(|| PathError::NotFound)
    }

    /// Current state of the congestion control algorithm for this path, for debugging purposes
    pub fn congestion_state(&self) -> Result<Box<dyn Controller>, PathError> {
        Ok(self
            .conn
            .state
            .lock("path_congestion_state")
            .inner
            .congestion_state(Some(self.id))?
            .clone_box())
    }

    /// Gracefully close this path
    ///
    /// Any send stream pinned (via [`SendStream::set_paths`]) exclusively to this path is
    /// stopped once the path is dropped, because the stream no longer has any valid path to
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
    /// [`SendStream::set_paths`]: crate::SendStream::set_paths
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

    /// Transmit `data` as an unreliable, unordered application datagram on this path.
    ///
    /// See [`Connection::send_datagram()`] for details.
    ///
    /// [`Connection::send_datagram()`]: crate::Connection::send_datagram
    pub fn send_datagram(&self, data: Bytes) -> Result<(), SendDatagramError> {
        let conn = &mut *self.conn.state.lock("path_send_datagram");
        if let Some(ref x) = conn.error {
            return Err(SendDatagramError::ConnectionLost(x.clone()));
        }
        use proto::SendDatagramError::*;
        match conn.inner.datagrams().send_on_path(self.id, data, true) {
            Ok(()) => {
                conn.wake();
                Ok(())
            }
            Err(e) => Err(match e {
                Blocked(..) => unreachable!(),
                UnsupportedByPeer => SendDatagramError::UnsupportedByPeer,
                Disabled => SendDatagramError::Disabled,
                TooLarge => SendDatagramError::TooLarge,
                PathNotFound => SendDatagramError::PathNotFound,
            }),
        }
    }

    /// Transmit `data` as an unreliable, unordered application datagram on this path
    ///
    /// Unlike [`send_datagram()`], this method will wait for buffer space during congestion
    /// conditions, which effectively prioritizes old datagrams over new datagrams.
    ///
    /// See [`Connection::send_datagram()`] for details.
    ///
    /// [`Connection::send_datagram()`]: Path::send_datagram
    pub fn send_datagram_wait(&self, data: Bytes) -> SendDatagram<'_> {
        SendDatagram::new(&self.conn, self.id, data)
    }

    /// Compute the maximum size of datagrams that may be passed to [`send_datagram()`] on this path.
    ///
    /// See [`Connection::max_datagram_size()`] for details.
    ///
    /// [`send_datagram()`]: Self::send_datagram
    /// [`Connection::max_datagram_size()`]: crate::Connection::max_datagram_size
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.conn
            .state
            .lock("max_datagram_size")
            .inner
            .datagrams()
            .max_size(Some(self.id))
    }

    /// Bytes available in the outgoing datagram buffer
    ///
    /// When greater than zero, calling [`send_datagram()`](Self::send_datagram) with a datagram of
    /// at most this size is guaranteed not to cause older datagrams to be dropped.
    pub fn datagram_send_buffer_space(&self) -> Result<usize, ClosePathError> {
        self.conn
            .state
            .lock("path_datagram_send_buffer_space")
            .inner
            .datagrams()
            .send_path_buffer_space(self.id)
            .ok_or_else(|| ClosePathError::AlreadyClosed)
    }
}
