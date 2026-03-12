use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

use proto::{
    ClosePathError, ConnectionError, PathError, PathId, PathStatusType, TransportErrorCode,
};
use tokio::sync::oneshot;

use crate::connection::ConnectionRef;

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

/// A validated and active path.
#[derive(Debug)]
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
        self.conn
            .state
            .lock("set_path_status")
            .inner
            .set_path_status(self.id, status)
    }

    /// The current remote [`PathStatusType`] of this path.
    pub fn remote_status(&self) -> Option<PathStatusType> {
        self.conn
            .state
            .lock("remote_path_status")
            .inner
            .remote_path_status(self.id)
    }

    /// Send a ping on this path.
    pub fn ping(&self) {
        self.conn
            .state
            .lock("ping_path")
            .inner
            .ping_on_path(self.id);
    }

    /// The DSCP value of this path, if any.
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

    /// Set the DSCP value for this path.
    ///
    /// This will affect the DSCP value used for outgoing packets on this path.
    /// It will not affect the DSCP value of already-sent packets or the DSCP value used for other paths.
    pub fn set_dscp(&self, dscp: u8) -> Result<(), PathError> {
        self.conn
            .state
            .lock("set_path_dscp")
            .inner
            .set_path_dscp(self.id, dscp)
    }

    /// Close the path.
    pub async fn close(&self) -> Result<TransportErrorCode, ClosePathError> {
        let path_id = self.id;
        let (close_tx, close_rx) = oneshot::channel();

        let mut state = self.conn.state.lock("close_path");
        let now = state.runtime.now();

        match state.inner.close_path(now, path_id) {
            Ok(()) => {
                state.wake();
                state.pending_path_closes.insert(path_id, close_tx);
            }
            Err(e) => {
                drop(close_tx);
                return Err(e);
            }
        }
        drop(state);

        // Wait for the path to be closed
        close_rx.await.map_err(|_| ClosePathError::AlreadyClosed)?
    }
}
