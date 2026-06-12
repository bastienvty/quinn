use std::collections::VecDeque;

use bytes::Bytes;
use thiserror::Error;
use tracing::{debug, trace};

use super::{Connection, PacketBuilder, PathId, PathMap};
use crate::{
    FrameStats, TransportError,
    frame::{Datagram, FrameStruct},
};

/// API to control datagram traffic
pub struct Datagrams<'a> {
    pub(super) conn: &'a mut Connection,
    // pub(super) groups: &'a mut Groups, // TODO(@bastienvty): steering groups at connection level
}

impl Datagrams<'_> {
    /// Queue an unreliable, unordered datagram for immediate transmission
    ///
    /// If `drop` is true, previously queued datagrams which are still unsent may be discarded to
    /// make space for this datagram, in order of oldest to newest. If `drop` is false, and there
    /// isn't enough space due to previously queued datagrams, this function will return
    /// `SendDatagramError::Blocked`. [`Event::DatagramsUnblocked`] will be emitted once datagrams
    /// have been sent.
    ///
    /// Returns `Err` iff a `len`-byte datagram cannot currently be sent.
    ///
    /// When multipath is enabled, the datagram is queued on the initial path. Use
    /// [`send_on_path`](Self::send_on_path) to target a specific path.
    pub fn send(&mut self, data: Bytes, drop: bool) -> Result<(), SendDatagramError> {
        self.send_on_path(PathId::INITIAL, data, drop)
    }

    /// Queue an unreliable, unordered datagram for transmission on a specific path
    ///
    /// Like [`send`](Self::send), but the datagram will only be sent on the specified `path_id`.
    /// Returns [`SendDatagramError::PathNotFound`] if the path does not exist.
    pub fn send_on_path(
        &mut self,
        path_id: PathId,
        data: Bytes,
        drop: bool,
    ) -> Result<(), SendDatagramError> {
        if self.conn.config.datagram_receive_buffer_size.is_none() {
            return Err(SendDatagramError::Disabled);
        }
        if self.conn.datagrams.outgoing.get(path_id).is_none() {
            return Err(SendDatagramError::PathNotFound);
        }
        let size = self
            .conn
            .path_ref(path_id)
            .ok_or(SendDatagramError::PathNotFound)?
            .config
            .datagram_send_buffer_size;
        let max = self
            .max_size(Some(path_id))
            .ok_or(SendDatagramError::UnsupportedByPeer)?;
        if data.len() > max {
            return Err(SendDatagramError::TooLarge);
        }
        let outgoing = self.conn.datagrams.outgoing.get_mut(path_id).unwrap();
        if drop {
            // TODO(@bastienvty): if this path's queue empties while the connection-wide
            // total is still over cap (because other paths have data), we fall through
            // and enqueue anyway, briefly exceeding the cap by one datagram. Fixing this
            // needs a cross-path drop policy (e.g. oldest-first across all queues).
            while !outgoing.queue.is_empty()
                && (outgoing.total > size
                    || self.conn.datagrams.outgoing_total
                        > self.conn.config.datagram_send_buffer_size)
            {
                let prev = outgoing
                    .pop_front()
                    .expect("datagrams.outgoing_total desynchronized");
                trace!(len = prev.data.len(), "dropping outgoing datagram");
                self.conn.datagrams.outgoing_total -= prev.data.len();
            }
        } else if outgoing.total + data.len() > size
            || self.conn.datagrams.outgoing_total + data.len()
                > self.conn.config.datagram_send_buffer_size
        {
            self.conn.datagrams.send_blocked = true;
            return Err(SendDatagramError::Blocked(data));
        }
        self.conn.datagrams.outgoing_total += data.len();
        outgoing.push_back(Datagram { data });
        Ok(())
    }

    /// Compute the maximum size of datagrams that may passed to `send_datagram`
    ///
    /// Returns `None` if datagrams are unsupported by the peer or disabled locally.
    ///
    /// This may change over the lifetime of a connection according to variation in the path MTU
    /// estimate. The peer can also enforce an arbitrarily small fixed limit, but if the peer's
    /// limit is large this is guaranteed to be a little over a kilobyte at minimum.
    ///
    /// Not necessarily the maximum size of received datagrams.
    pub fn max_size(&self, path_id: Option<PathId>) -> Option<usize> {
        // We use the conservative overhead bound for any packet number, reducing the budget by at
        // most 3 bytes, so that PN size fluctuations don't cause users sending maximum-size
        // datagrams to suffer avoidable packet loss.
        let max_size = match path_id {
            Some(path_id) => self.conn.path_ref(path_id).map_or_else(
                || self.conn.current_max_mtu() as usize,
                |data| data.current_mtu() as usize,
            ),
            None => self.conn.current_max_mtu() as usize,
        };
        let max_size = max_size - self.conn.predict_1rtt_overhead(None) - Datagram::SIZE_BOUND;
        let limit = self
            .conn
            .peer_params
            .max_datagram_frame_size?
            .into_inner()
            .saturating_sub(Datagram::SIZE_BOUND as u64);
        Some(limit.min(max_size as u64) as usize)
    }

    /// Receive an unreliable, unordered datagram
    pub fn recv(&mut self) -> Option<Bytes> {
        self.conn.datagrams.recv()
    }

    /// Bytes available in the outgoing datagram buffer
    ///
    /// When greater than zero, [`send`](Self::send)ing a datagram of at most this size is
    /// guaranteed not to cause older datagrams to be dropped.
    pub fn send_buffer_space(&self) -> usize {
        self.conn
            .config
            .datagram_send_buffer_size
            .saturating_sub(self.conn.datagrams.outgoing_total)
    }

    /// Bytes available in the outgoing datagram buffer for a specific path
    ///
    /// When greater than zero, [`send_on_path`](Self::send_on_path)ing a datagram of at most this
    /// size on the specified path is guaranteed not to cause older datagrams on that path to be
    /// dropped. Returns `None` if the path does not exist or is not yet active.
    pub fn send_path_buffer_space(&self, path_id: PathId) -> Option<usize> {
        let path = self.conn.path_ref(path_id)?;
        let queue = self.conn.datagrams.outgoing.get(path_id)?;
        Some(
            path.config
                .datagram_send_buffer_size
                .saturating_sub(queue.total),
        )
    }
}

/// Per-path outgoing datagram queue
///
/// Tracks both the queue of datagrams and the total byte count for the path,
/// ensuring consistent bookkeeping when datagrams are enqueued, dequeued, or dropped.
#[derive(Default)]
pub(super) struct OutgoingDatagram {
    /// Queued datagrams awaiting transmission on this path
    pub(super) queue: VecDeque<Datagram>,
    /// Total bytes of datagram payloads in `queue`
    total: usize,
}

impl OutgoingDatagram {
    fn push_front(&mut self, datagram: Datagram) {
        self.total += datagram.data.len();
        self.queue.push_front(datagram);
    }

    fn push_back(&mut self, datagram: Datagram) {
        self.total += datagram.data.len();
        self.queue.push_back(datagram);
    }

    fn pop_front(&mut self) -> Option<Datagram> {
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
pub(super) struct DatagramState {
    /// Number of bytes of datagrams that have been received by the local transport but not
    /// delivered to the application
    pub(super) recv_buffered: usize,
    /// Datagrams received from the peer, awaiting application consumption
    pub(super) incoming: VecDeque<Datagram>,
    /// Per-path outgoing datagram queues
    pub(super) outgoing: PathMap<OutgoingDatagram>,
    /// Total bytes across all per-path outgoing queues, used for global buffer accounting
    pub(super) outgoing_total: usize,
    /// Whether a send was blocked due to buffer pressure (triggers [`Event::DatagramsUnblocked`])
    pub(super) send_blocked: bool,
}

impl DatagramState {
    pub(super) fn received(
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
    pub(super) fn drop_oversized(&mut self, path_id: PathId, max_payload: usize) {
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

    /// Attempt to write a datagram frame into `buf`, consuming it from `self.outgoing`
    ///
    /// Returns whether a frame was written. At most `max_size` bytes will be written, including
    /// framing.
    pub(super) fn write(
        &mut self,
        path_id: PathId,
        builder: &mut PacketBuilder,
        stats: &mut FrameStats,
    ) -> bool {
        let Some(queue) = self.outgoing.get_mut(path_id) else {
            return false;
        };
        let Some(datagram) = queue.pop_front() else {
            return false;
        };

        if builder.frame_space_remaining() < datagram.size(true) {
            // Future work: we could be more clever about cramming small datagrams into
            // mostly-full packets when a larger one is queued first
            queue.push_front(datagram);
            return false;
        }

        self.outgoing_total -= datagram.data.len();
        builder.write_frame(datagram, stats);
        true
    }

    pub(super) fn recv(&mut self) -> Option<Bytes> {
        let x = self.incoming.pop_front()?.data;
        self.recv_buffered -= x.len();
        Some(x)
    }

    /// Total bytes of datagram payload queued for the given path
    pub(super) fn pending_data(&self, path_id: PathId) -> usize {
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
