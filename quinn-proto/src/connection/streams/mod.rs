use std::{collections::hash_map, io};

use bytes::Bytes;
use priority_queue::PriorityQueue;
use rustc_hash::FxBuildHasher;
use thiserror::Error;
use tracing::trace;

use super::spaces::Retransmits;
use crate::{Dir, IntoPathId, PathId, StreamId, VarInt, frame};

mod recv;
use recv::Recv;
pub use recv::{Chunks, ReadError, ReadableError};

mod send;
pub(crate) use send::{ByteSlice, BytesArray};
use send::{BytesSource, Send, SendState};
pub use send::{FinishError, WriteError, Written};

mod state;
#[allow(unreachable_pub)] // fuzzing only
pub use state::StreamsState;
use state::{get_or_insert_recv, get_or_insert_send};

/// Access to streams
pub struct Streams<'a> {
    pub(super) state: &'a mut StreamsState,
    pub(super) conn_state: &'a super::State,
}

#[allow(clippy::needless_lifetimes)] // Needed for cfg(fuzzing)
impl<'a> Streams<'a> {
    #[cfg(fuzzing)]
    pub fn new(state: &'a mut StreamsState, conn_state: &'a super::State) -> Self {
        Self { state, conn_state }
    }

    /// Open a single stream if possible
    ///
    /// Returns `None` if the streams in the given direction are currently exhausted.
    pub fn open(&mut self, dir: Dir) -> Option<StreamId> {
        if self.conn_state.is_closed() {
            return None;
        }

        // TODO: Queue STREAM_ID_BLOCKED if this fails
        if self.state.next[dir as usize] >= self.state.max[dir as usize] {
            return None;
        }

        self.state.next[dir as usize] += 1;
        let id = StreamId::new(self.state.side, dir, self.state.next[dir as usize] - 1);
        self.state.insert(false, id);
        self.state.send_streams += 1;
        Some(id)
    }

    /// Accept a remotely initiated stream of a certain directionality, if possible
    ///
    /// Returns `None` if there are no new incoming streams for this connection.
    /// Has no impact on the data flow-control or stream concurrency limits.
    pub fn accept(&mut self, dir: Dir) -> Option<StreamId> {
        if self.state.next_remote[dir as usize] == self.state.next_reported_remote[dir as usize] {
            return None;
        }

        let x = self.state.next_reported_remote[dir as usize];
        self.state.next_reported_remote[dir as usize] = x + 1;
        if dir == Dir::Bi {
            self.state.send_streams += 1;
        }

        Some(StreamId::new(!self.state.side, dir, x))
    }

    #[cfg(fuzzing)]
    pub fn state(&mut self) -> &mut StreamsState {
        self.state
    }

    /// The number of streams that may have unacknowledged data.
    pub fn send_streams(&self) -> usize {
        self.state.send_streams
    }

    /// The number of remotely initiated open streams of a certain directionality.
    ///
    /// Includes remotely initiated streams, which have not been accepted via [`accept`](Self::accept).
    /// These streams count against the respective concurrency limit reported by
    /// [`Connection::max_concurrent_streams`](super::Connection::max_concurrent_streams).
    pub fn remote_open_streams(&self, dir: Dir) -> u64 {
        // total opened - total closed = total opened - ( total permitted - total permitted unclosed )
        self.state.next_remote[dir as usize]
            - (self.state.max_remote[dir as usize]
                - self.state.allocated_remote_count[dir as usize])
    }

    /// Create a steering group pinned to the given candidate paths
    ///
    /// Each entry pairs a path with its priority within the group. Lower values are more
    /// preferred. Only the live candidates at the group's most preferred priority carry its
    /// data, the remaining entries are failover targets in priority order. A path may be
    /// named before it exists: that candidate starts out unusable and activates once the
    /// path is created and validated.
    ///
    /// Streams join the group with [`SendStream::set_group`]. The returned id stays valid
    /// for the lifetime of the connection. Passing no paths returns [`GroupId::DEFAULT`],
    /// whose candidate set is every path of the connection.
    pub fn create_group<P: IntoPathId>(&mut self, paths: &[(P, u8)]) -> GroupId {
        self.state
            .create_group(paths.iter().map(|(p, prio)| (PathId(p.as_raw()), *prio)))
    }

    /// Change the priority of a candidate path within a steering group
    ///
    /// Lower values are more preferred. The group's carrying set is re-derived from the new
    /// ranking at the next transmission, no streams are requeued. Applies equally to
    /// [`GroupId::DEFAULT`], which re-ranks the connection's paths for unrestricted streams.
    pub fn set_group_priority(
        &mut self,
        group: GroupId,
        path: impl IntoPathId,
        priority: u8,
    ) -> Result<(), GroupError> {
        self.state
            .set_group_priority(group, PathId(path.as_raw()), priority)
    }

    /// Add a candidate path to a steering group
    ///
    /// The path joins the group's failover ranking at the given priority. Lower values are
    /// more preferred. Like at group creation, a path may be added before it exists: that
    /// candidate starts out unusable and activates once the path is created and validated.
    /// Adding a path that is already a candidate just moves it to the new priority.
    ///
    /// Member streams are unaffected. The group's carrying set is re-derived from the new
    /// candidate set at the next transmission. Fails with [`GroupError::DefaultGroup`] for
    /// [`GroupId::DEFAULT`], whose candidate set tracks the connection's paths and cannot
    /// be edited.
    pub fn add_group_path(
        &mut self,
        group: GroupId,
        path: impl IntoPathId,
        priority: u8,
    ) -> Result<(), GroupError> {
        self.state
            .add_group_path(group, PathId(path.as_raw()), priority)
    }

    /// Remove a candidate path from a steering group
    ///
    /// Member streams are unaffected and fail over to the remaining candidates at the next
    /// transmission. Removing the last candidate fails with [`GroupError::LastCandidate`]:
    /// a group can never be emptied by an edit, move its streams out instead. Fails with
    /// [`GroupError::DefaultGroup`] for [`GroupId::DEFAULT`], whose candidate set tracks
    /// the connection's paths and cannot be edited.
    pub fn remove_group_path(
        &mut self,
        group: GroupId,
        path: impl IntoPathId,
    ) -> Result<(), GroupError> {
        self.state.remove_group_path(group, PathId(path.as_raw()))
    }
}

/// Access to streams
pub struct RecvStream<'a> {
    pub(super) id: StreamId,
    pub(super) state: &'a mut StreamsState,
    pub(super) pending: &'a mut Retransmits,
}

impl RecvStream<'_> {
    /// Read from the given recv stream
    ///
    /// `max_length` limits the maximum size of the returned `Bytes` value; passing `usize::MAX`
    /// will yield the best performance. `ordered` will make sure the returned chunk's offset will
    /// have an offset exactly equal to the previously returned offset plus the previously returned
    /// bytes' length.
    ///
    /// Yields `Ok(None)` if the stream was finished. Otherwise, yields a segment of data and its
    /// offset in the stream. If `ordered` is `false`, segments may be received in any order, and
    /// the `Chunk`'s `offset` field can be used to determine ordering in the caller.
    ///
    /// While most applications will prefer to consume stream data in order, unordered reads can
    /// improve performance when packet loss occurs and data cannot be retransmitted before the flow
    /// control window is filled. On any given stream, you can switch from ordered to unordered
    /// reads, but ordered reads on streams that have seen previous unordered reads will return
    /// `ReadError::IllegalOrderedRead`.
    pub fn read(&mut self, ordered: bool) -> Result<Chunks<'_>, ReadableError> {
        Chunks::new(self.id, ordered, self.state, self.pending)
    }

    /// Stop accepting data on the given receive stream
    ///
    /// Discards unread data and notifies the peer to stop transmitting. Once stopped, further
    /// attempts to operate on a stream will yield `ClosedStream` errors.
    pub fn stop(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        let mut entry = match self.state.recv.entry(self.id) {
            hash_map::Entry::Occupied(s) => s,
            hash_map::Entry::Vacant(_) => return Err(ClosedStream { _private: () }),
        };
        let stream = get_or_insert_recv(self.state.stream_receive_window)(entry.get_mut());

        let (read_credits, stop_sending) = stream.stop()?;
        if stop_sending.should_transmit() {
            self.pending.stop_sending.push(frame::StopSending {
                id: self.id,
                error_code,
            });
        }

        // We need to keep stopped streams around until they're finished or reset so we can update
        // connection-level flow control to account for discarded data. Otherwise, we can discard
        // state immediately.
        if !stream.final_offset_unknown() {
            let recv = entry.remove().expect("must have recv when stopping");
            self.state.stream_recv_freed(self.id, recv);
        }

        if self.state.add_read_credits(read_credits).should_transmit() {
            self.pending.max_data = true;
        }

        Ok(())
    }

    /// Check whether this stream has been reset by the peer, returning the reset error code if so
    ///
    /// After returning `Ok(Some(_))` once, stream state will be discarded and all future calls will
    /// return `Err(ClosedStream)`.
    pub fn received_reset(&mut self) -> Result<Option<VarInt>, ClosedStream> {
        let hash_map::Entry::Occupied(entry) = self.state.recv.entry(self.id) else {
            return Err(ClosedStream { _private: () });
        };
        let Some(s) = entry.get().as_ref().and_then(|s| s.as_open_recv()) else {
            return Ok(None);
        };
        if s.stopped {
            return Err(ClosedStream { _private: () });
        }
        let Some(code) = s.reset_code() else {
            return Ok(None);
        };

        // Clean up state after application observes the reset, since there's no reason for the
        // application to attempt to read or stop the stream once it knows it's reset
        let (_, recv) = entry.remove_entry();
        self.state
            .stream_recv_freed(self.id, recv.expect("must have recv on reset"));
        self.state.queue_max_stream_id(self.pending);

        Ok(Some(code))
    }
}

/// Access to streams
pub struct SendStream<'a> {
    pub(super) id: StreamId,
    pub(super) state: &'a mut StreamsState,
    pub(super) pending: &'a mut Retransmits,
    pub(super) conn_state: &'a super::State,
}

#[allow(clippy::needless_lifetimes)] // Needed for cfg(fuzzing)
impl<'a> SendStream<'a> {
    #[cfg(fuzzing)]
    pub fn new(
        id: StreamId,
        state: &'a mut StreamsState,
        pending: &'a mut Retransmits,
        conn_state: &'a super::State,
    ) -> Self {
        Self {
            id,
            state,
            pending,
            conn_state,
        }
    }

    /// Send data on the given stream
    ///
    /// Returns the number of bytes successfully written.
    pub fn write(&mut self, data: &[u8]) -> Result<usize, WriteError> {
        Ok(self.write_source(&mut ByteSlice::from_slice(data))?.bytes)
    }

    /// Send data on the given stream
    ///
    /// Returns the number of bytes and chunks successfully written.
    /// Note that this method might also write a partial chunk. In this case
    /// [`Written::chunks`] will not count this chunk as fully written. However
    /// the chunk will be advanced and contain only non-written data after the call.
    pub fn write_chunks(&mut self, data: &mut [Bytes]) -> Result<Written, WriteError> {
        self.write_source(&mut BytesArray::from_chunks(data))
    }

    fn write_source<B: BytesSource>(&mut self, source: &mut B) -> Result<Written, WriteError> {
        if self.conn_state.is_closed() {
            trace!(%self.id, "write blocked; connection draining");
            return Err(WriteError::Blocked);
        }

        let limit = self.state.write_limit();

        let max_send_data = self.state.max_send_data(self.id);

        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(WriteError::ClosedStream)?;

        if limit == 0 {
            trace!(
                stream = %self.id, max_data = self.state.max_data, data_sent = self.state.data_sent,
                "write blocked by connection-level flow control or send window"
            );
            if !stream.connection_blocked {
                stream.connection_blocked = true;
                self.state.connection_blocked.push(self.id);
            }
            return Err(WriteError::Blocked);
        }

        let was_pending = stream.is_pending();
        let written = stream.write(source, limit)?;
        self.state.data_sent += written.bytes as u64;
        self.state.unacked_data += written.bytes as u64;
        trace!(stream = %self.id, "wrote {} bytes", written.bytes);
        if !was_pending {
            self.state.enqueue_pending(self.id);
        }
        Ok(written)
    }

    /// Check if this stream was stopped, get the reason if it was
    pub fn stopped(&self) -> Result<Option<VarInt>, ClosedStream> {
        match self.state.send.get(&self.id).as_ref() {
            Some(Some(s)) => Ok(s.stop_reason),
            Some(None) => Ok(None),
            None => Err(ClosedStream { _private: () }),
        }
    }

    /// Finish a send stream, signalling that no more data will be sent.
    ///
    /// If this fails, no [`StreamEvent::Finished`] will be generated.
    ///
    /// [`StreamEvent::Finished`]: crate::StreamEvent::Finished
    pub fn finish(&mut self) -> Result<(), FinishError> {
        let max_send_data = self.state.max_send_data(self.id);
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(FinishError::ClosedStream)?;

        let was_pending = stream.is_pending();
        stream.finish()?;
        if !was_pending {
            self.state.enqueue_pending(self.id);
        }

        Ok(())
    }

    /// Abandon transmitting data on a stream
    ///
    /// # Panics
    /// - when applied to a receive stream
    pub fn reset(&mut self, error_code: VarInt) -> Result<(), ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(ClosedStream { _private: () })?;

        if matches!(stream.state, SendState::ResetSent) {
            // Redundant reset call
            return Err(ClosedStream { _private: () });
        }

        // Restore the portion of the send window consumed by the data that we aren't about to
        // send. We leave flow control alone because the peer's responsible for issuing additional
        // credit based on the final offset communicated in the RESET_STREAM frame we send.
        self.state.unacked_data -= stream.pending.unacked();
        stream.reset();
        self.pending.reset_stream.push((self.id, error_code));
        // A reset stream produces no STREAM frames, so it must leave its queue
        self.state.dequeue(self.id);

        // Don't reopen an already-closed stream we haven't forgotten yet
        Ok(())
    }

    /// Set the priority of a stream
    ///
    /// # Panics
    /// - when applied to a receive stream
    pub fn set_priority(&mut self, priority: i32) -> Result<(), ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(ClosedStream { _private: () })?;

        stream.priority = priority;
        // Reorder this stream within its group's queue. `change_priority` no-ops where the
        // stream is absent, so there is no need to know its group here.
        self.state.change_stream_priority(self.id, priority);
        Ok(())
    }

    /// Get the priority of a stream
    ///
    /// # Panics
    /// - when applied to a receive stream
    pub fn priority(&self) -> Result<i32, ClosedStream> {
        let stream = self
            .state
            .send
            .get(&self.id)
            .ok_or(ClosedStream { _private: () })?;

        Ok(stream.as_ref().map(|s| s.priority).unwrap_or_default())
    }

    /// Move the stream to a steering group
    ///
    /// The stream's data is from then on sent only on the group's candidate paths, failing
    /// over among them by their priority within the group. Every stream starts out in
    /// [`GroupId::DEFAULT`], whose candidates are all paths, and may be moved back to it.
    pub fn set_group(&mut self, group: GroupId) -> Result<(), GroupError> {
        let max_send_data = self.state.max_send_data(self.id);
        self.state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(GroupError::ClosedStream)?;

        self.state.set_stream_group(self.id, group)
    }

    /// Get the steering group of the stream
    pub fn group(&self) -> Result<GroupId, ClosedStream> {
        let stream = self
            .state
            .send
            .get(&self.id)
            .ok_or(ClosedStream { _private: () })?;

        Ok(stream
            .as_ref()
            .map(|s| GroupId(s.group as u32))
            .unwrap_or(GroupId::DEFAULT))
    }
}

/// Identifier of a steering group within a connection
///
/// A steering group restricts its member streams to a set of candidate paths, ranked by a
/// per-group priority. Obtained from [`Streams::create_group`] and applied to streams with
/// [`SendStream::set_group`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupId(u32);

impl GroupId {
    /// The connection's default group
    ///
    /// Its candidate set is every path of the connection, so member streams are not
    /// restricted. Every stream starts out in this group.
    pub const DEFAULT: Self = Self(0);
}

impl Default for GroupId {
    fn default() -> Self {
        Self(Default::default())
    }
}

/// Errors when operating on a steering group
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GroupError {
    /// The stream has not been opened or has already been finished or reset
    #[error("closed stream")]
    ClosedStream,
    /// The group was never created on this connection
    #[error("unknown group")]
    UnknownGroup,
    /// The path is not a candidate of the group
    #[error("path is not a candidate of the group")]
    UnknownPath,
    /// The path is the group's last candidate, removing it would empty the group
    #[error("removing the group's last candidate")]
    LastCandidate,
    /// The default group's candidate set tracks the connection's paths and cannot be edited
    #[error("the default group's candidate set cannot be edited")]
    DefaultGroup,
}

/// Sort key of a queue's head stream, comparable across groups
///
/// A reinserted `next` stream outranks any queued entry so that an interrupted stream is
/// finished before others get to write, mirroring the order `pop` yields within one queue.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum HeadKey {
    Queued(PendingStream),
    Next,
}

/// A queue of streams with pending outgoing data, sorted by priority
struct PendingStreamsQueue {
    streams: PriorityQueue<StreamId, PendingStream, FxBuildHasher>,
    /// The next stream to write out. This is `Some` when `TransportConfig::send_fairness(false)` and writing a stream is
    /// interrupted while the stream still has some pending data. See `reinsert_pending()`.
    next: Option<(StreamId, PendingStream)>,
}

impl PendingStreamsQueue {
    fn new() -> Self {
        Self {
            streams: PriorityQueue::with_default_hasher(),
            next: None,
        }
    }

    fn peek_key(&self) -> Option<HeadKey> {
        if self.next.is_some() {
            return Some(HeadKey::Next);
        }
        self.streams.peek().map(|(_, s)| HeadKey::Queued(*s))
    }

    /// Reinsert a stream that was pending and still contains unsent data.
    fn reinsert_pending(&mut self, id: StreamId, priority: i32) {
        assert!(self.next.is_none());

        self.next = Some((
            id,
            PendingStream {
                priority,
                recency: 0, // the value here doesn't really matter
            },
        ));
    }

    /// Push a pending stream ID with the given priority, queued after any already-queued streams for the priority
    ///
    /// `recency` comes from the connection-wide counter so that queue heads of different groups
    /// compare meaningfully against each other.
    fn push_pending(&mut self, id: StreamId, priority: i32, recency: u64) {
        // Note that in the case where fairness is disabled, if we have a reinserted stream we don't
        // bump it even if priority > next.priority. In order to minimize fragmentation we
        // always try to complete a stream once part of it has been written.

        // As the recency counter is monotonically decreasing, we know that using its value to sort this stream will queue it
        // after all other queued streams of the same priority.
        // This is enough to implement round-robin scheduling for streams that are still pending even after being handled,
        // as in that case they are removed from the `BinaryHeap`, handled, and then immediately reinserted.
        self.streams.push(id, PendingStream { priority, recency });
    }

    fn remove(&mut self, id: StreamId) {
        self.streams.remove(&id);
        self.next.take_if(|(i, _)| *i == id);
    }

    fn change_priority(&mut self, id: StreamId, priority: i32) {
        if let Some(pending) = self.streams.get(&id).map(|(_, s)| s) {
            self.streams.change_priority(
                &id,
                PendingStream {
                    priority,
                    recency: pending.recency,
                },
            );
        }
        if let Some((i, s)) = self.next.as_mut() {
            if *i == id {
                s.priority = priority;
            }
        }
    }

    #[allow(dead_code)]
    fn peek(&self) -> Option<StreamId> {
        self.next
            .as_ref()
            .map(|(i, _)| *i)
            .or_else(|| self.streams.peek().map(|(i, _)| *i))
    }

    fn pop(&mut self) -> Option<StreamId> {
        self.next
            .take()
            .map(|(i, _)| i)
            .or_else(|| self.streams.pop().map(|(i, _)| i))
    }

    fn clear(&mut self) {
        self.next = None;
        self.streams.clear();
    }

    fn iter(&self) -> impl Iterator<Item = StreamId> + '_ {
        self.next
            .as_ref()
            .map(|(i, _)| *i)
            .into_iter()
            .chain(self.streams.iter().map(|(i, _)| *i))
    }

    /// Whether the queue contains an entry for the given stream
    #[cfg(test)]
    fn contains(&self, id: StreamId) -> bool {
        self.next.as_ref().map(|(i, _)| *i) == Some(id) || self.streams.get(&id).is_some()
    }

    fn is_empty(&self) -> bool {
        self.next.is_none() && self.streams.is_empty()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.streams.len() + self.next.is_some() as usize
    }
}

/// The [`StreamId`] of a stream with pending data queued, ordered by its priority and recency
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PendingStream {
    /// The priority of the stream
    // Note that this field should be kept above the `recency` field, in order for the `Ord` derive to be correct
    // (See https://doc.rust-lang.org/stable/std/cmp/trait.Ord.html#derivable)
    priority: i32,
    /// A tie-breaker for streams of the same priority, used to improve fairness by implementing round-robin scheduling:
    /// Larger values are prioritized, so it is initialised to `u64::MAX`, and when a stream writes data, we know
    /// that it currently has the highest recency value, so it is deprioritized by setting its recency to 1 less than the
    /// previous lowest recency value, such that all other streams of this priority will get processed once before we get back
    /// round to this one
    recency: u64,
}

/// Application events about streams
#[derive(Debug, PartialEq, Eq)]
pub enum StreamEvent {
    /// One or more new streams has been opened and might be readable
    Opened {
        /// Directionality for which streams have been opened
        dir: Dir,
    },
    /// A currently open stream likely has data or errors waiting to be read
    Readable {
        /// Which stream is now readable
        id: StreamId,
    },
    /// A formerly write-blocked stream might be ready for a write or have been stopped
    ///
    /// Only generated for streams that are currently open.
    Writable {
        /// Which stream is now writable
        id: StreamId,
    },
    /// A finished stream has been fully acknowledged or stopped
    Finished {
        /// Which stream has been finished
        id: StreamId,
    },
    /// The peer asked us to stop sending on an outgoing stream
    Stopped {
        /// Which stream has been stopped
        id: StreamId,
        /// Error code supplied by the peer
        error_code: VarInt,
    },
    /// At least one new stream of a certain directionality may be opened
    Available {
        /// Directionality for which streams are newly available
        dir: Dir,
    },
}

/// Application events about steering groups
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupEvent {
    /// A steering group was left without any usable candidate path
    ///
    /// Member streams stay queued but none of their data is transmitted until a candidate
    /// recovers or a usable one is added. A group created without any usable candidate
    /// announces itself with this event, so for any group suspension and resumption always
    /// alternate. The application decides how to react, for example by opening a
    /// replacement path and adding it to the group.
    Suspended {
        /// The group that can no longer transmit
        group: GroupId,
    },
    /// A suspended steering group regained a usable candidate path
    ///
    /// Transmission of the member streams' queued data resumes on its own, no recovery
    /// work is needed.
    Resumed {
        /// The group that can transmit again
        group: GroupId,
    },
}

/// Indicates whether a frame needs to be transmitted
///
/// This type wraps around bool and uses the `#[must_use]` attribute in order
/// to prevent accidental loss of the frame transmission requirement.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
#[must_use = "A frame might need to be enqueued"]
pub struct ShouldTransmit(bool);

impl ShouldTransmit {
    /// Returns whether a frame should be transmitted
    pub fn should_transmit(self) -> bool {
        self.0
    }
}

/// Error indicating that a stream has not been opened or has already been finished or reset
#[derive(Debug, Default, Error, Clone, PartialEq, Eq)]
#[error("closed stream")]
pub struct ClosedStream {
    _private: (),
}

impl From<ClosedStream> for io::Error {
    fn from(x: ClosedStream) -> Self {
        Self::new(io::ErrorKind::NotConnected, x)
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum StreamHalf {
    Send,
    Recv,
}
