use std::collections::VecDeque;

use bytes::Bytes;
use thiserror::Error;
use tracing::{debug, trace};

use super::{Connection, GroupId, PacketBuilder, PathId, Steering};
use crate::{FrameStats, TransportError, frame::Datagram};

/// API to control datagram traffic
pub struct Datagrams<'a> {
    pub(super) conn: &'a mut Connection,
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
    /// The datagram is queued on [`GroupId::DEFAULT`], whose candidate set is every path of the
    /// connection. Use [`send_on_group`](Self::send_on_group) to confine it to a steering group.
    pub fn send(&mut self, data: Bytes, drop: bool) -> Result<(), SendDatagramError> {
        self.send_on_group(GroupId::DEFAULT, data, drop)
    }

    /// Queue an unreliable, unordered datagram for transmission via a steering group
    ///
    /// Like [`send`](Self::send), but the datagram is queued on `group_id` and transmitted on
    /// whichever of the group's carrying paths can carry it. Returns
    /// [`SendDatagramError::UnknownGroup`] if the group was never created on this connection.
    pub fn send_on_group(
        &mut self,
        group_id: GroupId,
        data: Bytes,
        drop: bool,
    ) -> Result<(), SendDatagramError> {
        if self.conn.config.datagram_receive_buffer_size.is_none() {
            return Err(SendDatagramError::Disabled);
        }
        if self
            .conn
            .datagrams
            .outgoing
            .get(group_id.0 as usize)
            .is_none()
        {
            return Err(SendDatagramError::UnknownGroup);
        }
        let max = self
            .max_size_on_group(group_id)
            .ok_or(SendDatagramError::UnsupportedByPeer)?;
        if data.len() > max {
            return Err(SendDatagramError::TooLarge);
        }
        let limit = self.conn.config.datagram_send_buffer_size;
        let outgoing = self
            .conn
            .datagrams
            .outgoing
            .get_mut(group_id.0 as usize)
            .unwrap();
        if drop {
            // Eviction is within this group's queue, oldest first. A cross-group policy that
            // reclaims from other groups when this one is already small is future work.
            while !outgoing.queue.is_empty() && self.conn.datagrams.outgoing_total > limit {
                let prev = outgoing
                    .pop_front()
                    .expect("datagrams.outgoing_total desynchronized");
                trace!(len = prev.data.len(), "dropping outgoing datagram");
                self.conn.datagrams.outgoing_total -= prev.data.len();
            }
        } else if self.conn.datagrams.outgoing_total + data.len() > limit {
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
        self.conn.datagram_max_size(path_id)
    }

    /// The largest datagram payload [`send_on_group`] will currently accept for `group_id`
    ///
    /// The basis depends on how the group uses its paths. Datagrams are atomic, so whichever path
    /// ends up transmitting one must be able to carry it whole.
    ///
    /// - A failover group (candidates across more than one priority tier) is bounded to the
    ///   *smallest* MTU among its whole candidate set. Only its most preferred tier carries, so a
    ///   value a lower tier could not honor would have to be dropped the instant the group fails
    ///   over onto it. Bounding to the minimum keeps every accepted datagram sendable on every tier
    ///   it could switch to.
    /// - A single-tier group carries all of its usable candidates at once and never switches onto a
    ///   not-yet-carrying path, so it is bounded to the *largest* MTU among its carrying paths: a
    ///   datagram that fits any carrying path can be transmitted on it. This is the basis
    ///   [`GroupId::DEFAULT`] always uses.
    ///
    /// A group with no relevant path whose MTU is known falls back to the connection's most
    /// generous MTU.
    ///
    /// Returns `None` when the peer does not support datagrams or the group was never created.
    ///
    /// [`send_on_group`]: Self::send_on_group
    /// [`GroupId::DEFAULT`]: crate::GroupId::DEFAULT
    pub fn max_size_on_group(&self, group_id: GroupId) -> Option<usize> {
        let bound = if self.conn.steering.is_failover_group(group_id).ok()? {
            // Must fit every tier it could fail over to, including a backup that is currently down.
            self.conn
                .steering
                .get_all_paths(group_id)
                .ok()?
                .filter_map(|p| self.max_size(Some(p)))
                .min()
        } else {
            // A datagram can ride any carrying path, so the most generous one sets the bound.
            self.conn
                .steering
                .get_paths(group_id)
                .ok()?
                .iter()
                .filter_map(|&p| self.max_size(Some(p)))
                .max()
        };
        bound.or_else(|| self.max_size(None))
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
}

/// A steering group's outgoing datagram queue
///
/// Tracks both the queue of datagrams and the total byte count for the group,
/// ensuring consistent bookkeeping when datagrams are enqueued, dequeued, or dropped.
#[derive(Default)]
struct OutgoingDatagram {
    /// Queued datagrams awaiting transmission on one of the group's carrying paths
    queue: VecDeque<Datagram>,
    /// Total bytes of datagram payloads in `queue`
    total: usize,
}

impl OutgoingDatagram {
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
pub(super) struct DatagramState {
    /// Number of bytes of datagrams that have been received by the local transport but not
    /// delivered to the application
    pub(super) recv_buffered: usize,
    /// Datagrams received from the peer, awaiting application consumption
    pub(super) incoming: VecDeque<Datagram>,
    /// Per-group outgoing datagram queues, indexed by [`GroupId`]
    ///
    /// The datagram column of the connection's steering groups, kept index-aligned with group
    /// creation by [`Self::push_group_queue`]. Entry 0 is always [`GroupId::DEFAULT`].
    outgoing: Vec<OutgoingDatagram>,
    /// Total bytes across all per-group outgoing queues, used for global buffer accounting
    pub(super) outgoing_total: usize,
    /// Whether a send was blocked due to buffer pressure (triggers [`Event::DatagramsUnblocked`])
    pub(super) send_blocked: bool,
    /// The [`GroupId`] index last served by [`Self::write`], for round-robin selection among the
    /// groups sharing a transmitting path
    ///
    /// The next write prefers the lowest carrying group with an index greater than this, wrapping
    /// to the lowest when none qualifies. Initialized past every index so the first write picks
    /// the lowest carrying group.
    // Future work if needed: Per-connection, not per-path: with ~one datagram per packet, another
    // path can keep resetting it past a group and starve that group's peers on a path. Fairness only.
    // Per-path cursor fixes it.
    rr_cursor: u32,
}

impl Default for DatagramState {
    fn default() -> Self {
        Self {
            recv_buffered: 0,
            incoming: VecDeque::new(),
            outgoing: vec![OutgoingDatagram::default()],
            outgoing_total: 0,
            send_blocked: false,
            rr_cursor: u32::MAX,
        }
    }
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

    /// Discard a group's outgoing datagrams with a payload larger than `max_payload` bytes
    ///
    /// Called when a carrying path's MTU shrinks, with `max_payload` the largest payload any of
    /// the group's carrying paths can still send. A datagram exceeding it fits no carrying path
    /// and would otherwise block the group's queue, so it is dropped.
    pub(super) fn drop_oversized_in_group(&mut self, group_id: GroupId, max_payload: usize) {
        let Some(queue) = self.outgoing.get_mut(group_id.0 as usize) else {
            return;
        };
        let before = queue.total;
        queue.retain(|datagram| {
            if datagram.data.len() <= max_payload {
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

    /// Drop every queued datagram of a group, reclaiming its buffer space
    ///
    /// Called when a group loses its last candidate path: its datagrams can never be
    /// transmitted, so they are discarded like the per-path queue was on path abandonment.
    pub(super) fn discard_group(&mut self, group_id: GroupId) {
        let Some(queue) = self.outgoing.get_mut(group_id.0 as usize) else {
            return;
        };
        self.outgoing_total -= queue.total;
        queue.queue.clear();
        queue.total = 0;
    }

    /// Attempt to write a datagram frame into `buf`, consuming it from `self.outgoing`
    ///
    /// Returns whether a frame was written. At most `max_size` bytes will be written, including
    /// framing.
    pub(super) fn write(
        &mut self,
        builder: &mut PacketBuilder,
        steering: &Steering,
        path_id: PathId,
        stats: &mut FrameStats,
    ) -> bool {
        let space = builder.frame_space_remaining();

        // Round-robin among the groups carrying on this path whose head datagram fits the
        // remaining frame space, so no single group monopolizes the path. Candidates come in
        // ascending index order: take the first one past the cursor, else wrap to the lowest.
        // A datagram too big for this path fits no fitting head here and is left for a sibling
        // carrying path.
        // Future work: cram a small datagram from one group behind a too-big head in another,
        // rather than ending the packet.
        let mut wrap = None; // lowest fitting group
        let mut next = None; // first fitting group after last used
        for gi in steering.carrying_groups(path_id) {
            let fits = self
                .outgoing
                .get(gi)
                .and_then(|q| q.queue.front())
                .is_some_and(|d| d.size(true) <= space);
            if !fits {
                continue;
            }
            wrap.get_or_insert(gi);
            if gi as u32 > self.rr_cursor {
                next = Some(gi);
                break;
            }
        }
        let Some(gi) = next.or(wrap) else {
            return false; // no carrying group has a fitting head
        };

        self.rr_cursor = gi as u32;
        let datagram = self.outgoing[gi].pop_front().unwrap();
        self.outgoing_total -= datagram.data.len();
        builder.write_frame(datagram, stats);
        true
    }

    pub(super) fn recv(&mut self) -> Option<Bytes> {
        let x = self.incoming.pop_front()?.data;
        self.recv_buffered -= x.len();
        Some(x)
    }

    /// Append the outgoing datagram queue for a freshly created steering group
    ///
    /// Driven by [`Groups::create`], the single registration step, so the column stays
    /// index-aligned with the steering registry. The new group is always the next index, as
    /// slots are appended one at a time and never reclaimed.
    ///
    /// [`Groups::create`]: crate::Groups::create
    pub(in crate::connection) fn push_group_queue(&mut self, group_id: GroupId) {
        debug_assert_eq!(self.outgoing.len(), group_id.0 as usize);
        self.outgoing.push(OutgoingDatagram::default());
    }

    /// Total bytes of datagram payload queued for the groups carrying on `path_id`
    pub(super) fn pending_data(&self, steering: &Steering, path_id: PathId) -> usize {
        steering
            .carrying_groups(path_id)
            .filter_map(|gi| self.outgoing.get(gi))
            .map(|q| q.total)
            .sum()
    }

    /// Whether any datagram payload is queued for the groups carrying on `path_id`
    pub(super) fn has_pending(&self, steering: &Steering, path_id: PathId) -> bool {
        steering
            .carrying_groups(path_id)
            .filter_map(|gi| self.outgoing.get(gi))
            .any(|q| q.total > 0)
    }

    /// Queue length and queued payload bytes for the groups carrying on `path_id`
    pub(super) fn queue_stats(&self, steering: &Steering, path_id: PathId) -> (usize, usize) {
        steering
            .carrying_groups(path_id)
            .filter_map(|gi| self.outgoing.get(gi))
            .fold((0, 0), |(n, b), q| (n + q.queue.len(), b + q.total))
    }

    pub(super) fn has_fitting_datagram(
        &self,
        steering: &Steering,
        path_id: PathId,
        max_size: usize,
    ) -> bool {
        steering
            .carrying_groups(path_id)
            .filter_map(|gi| self.outgoing.get(gi))
            .filter_map(|q| q.queue.front())
            .any(|x| x.size(true) <= max_size)
    }

    pub(super) fn queued_datagrams(&self) -> usize {
        self.outgoing.iter().map(|q| q.queue.len()).sum()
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
    /// The steering group specified by the caller was never created on this connection
    #[error("unknown steering group")]
    UnknownGroup,
}
