use std::collections::VecDeque;

use bytes::Bytes;
use thiserror::Error;
use tracing::{debug, trace};

use super::{PathId, PathMap};
use crate::{
    TransportError,
    frame::{Datagram, FrameStruct},
};

/// Per-path outgoing datagram queue
///
/// Tracks both the queue of datagrams and the total byte count for the path,
/// ensuring consistent bookkeeping when datagrams are enqueued, dequeued, or dropped.
#[derive(Default)]
pub(crate) struct OutgoingDatagram {
    /// Queued datagrams awaiting transmission on this path
    pub(crate) queue: VecDeque<Datagram>,
    /// Total bytes of datagram payloads in `queue`
    pub(crate) total: usize,
}

impl OutgoingDatagram {
    pub(crate) fn push_front(&mut self, datagram: Datagram) {
        self.total += datagram.data.len();
        self.queue.push_front(datagram);
    }

    pub(crate) fn push_back(&mut self, datagram: Datagram) {
        self.total += datagram.data.len();
        self.queue.push_back(datagram);
    }

    pub(crate) fn pop_front(&mut self) -> Option<Datagram> {
        let datagram = self.queue.pop_front()?;
        self.total -= datagram.data.len();
        Some(datagram)
    }

    fn retain(&mut self, mut f: impl FnMut(&Datagram) -> bool) {
        self.queue.retain(|datagram| {
            if f(datagram) {
                true
            } else {
                self.total -= datagram.data.len();
                false
            }
        });
    }
}

/// Internal state tracking incoming and outgoing datagrams
#[derive(Default)]
pub(crate) struct DatagramState {
    /// Number of bytes of datagrams that have been received by the local transport but not
    /// delivered to the application
    pub(crate) recv_buffered: usize,
    /// Datagrams received from the peer, awaiting application consumption
    pub(crate) incoming: VecDeque<Datagram>,
    /// Per-path outgoing datagram queues
    pub(crate) outgoing: PathMap<OutgoingDatagram>,
    /// Total bytes across all per-path outgoing queues, used for global buffer accounting
    pub(crate) outgoing_total: usize,
    /// Whether a send was blocked due to buffer pressure (triggers [`Event::DatagramsUnblocked`])
    pub(crate) send_blocked: bool,
}

impl DatagramState {
    pub(crate) fn received(
        &mut self,
        datagram: Datagram,
        window: &Option<usize>,
    ) -> Result<bool, TransportError> {
        let window = match window {
            None => {
                return Err(TransportError::PROTOCOL_VIOLATION(
                    "unexpected DATAGRAM frame",
                ));
            }
            Some(x) => *x,
        };

        if datagram.data.len() > window {
            return Err(TransportError::PROTOCOL_VIOLATION("oversized datagram"));
        }

        let was_empty = self.recv_buffered == 0;
        while datagram.data.len() + self.recv_buffered > window {
            debug!("dropping stale datagram");
            self.recv();
        }

        self.recv_buffered += datagram.data.len();
        self.incoming.push_back(datagram);
        Ok(was_empty)
    }

    /// Discard outgoing datagrams with a payload larger than `max_payload` bytes
    ///
    /// Used to ensure that reductions in MTU don't get us stuck in a state where we have a datagram
    /// queued but can't send it.
    pub(crate) fn drop_oversized(&mut self, path_id: PathId, max_payload: usize) {
        let Some(queue) = self.outgoing.get_mut(path_id) else {
            return;
        };
        let before = queue.total;
        queue.retain(|datagram| {
            if datagram.data.len() < max_payload {
                true
            } else {
                trace!(
                    "dropping {} byte datagram violating {} byte limit",
                    datagram.data.len(),
                    max_payload
                );
                false
            }
        });
        self.outgoing_total -= before - queue.total;
    }

    pub(crate) fn recv(&mut self) -> Option<Bytes> {
        let x = self.incoming.pop_front()?.data;
        self.recv_buffered -= x.len();
        Some(x)
    }

    /// Total bytes of datagram payload queued for the given path
    pub(crate) fn pending_data(&self, path_id: PathId) -> usize {
        self.outgoing
            .get(path_id)
            .map(|q| q.total)
            .unwrap_or_default()
    }
}

/// Errors that can arise when sending a datagram
#[derive(Debug, Error, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SendDatagramError {
    /// The peer does not support receiving datagram frames
    #[error("datagrams not supported by peer")]
    UnsupportedByPeer,
    /// Datagram support is disabled locally
    #[error("datagram support disabled")]
    Disabled,
    /// The datagram is larger than the connection can currently accommodate
    ///
    /// Indicates that the path MTU minus overhead or the limit advertised by the peer has been
    /// exceeded.
    #[error("datagram too large")]
    TooLarge,
    /// Send would block
    #[error("datagram send blocked")]
    Blocked(Bytes),
    /// The path specified by the caller does not exist or is not currently active
    #[error("path not found")]
    PathNotFound,
}
