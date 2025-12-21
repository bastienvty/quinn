use std::{
    collections::{BTreeMap, HashMap, VecDeque, hash_map},
    io,
};

use bytes::Bytes;
use thiserror::Error;
use tracing::trace;

use super::spaces::{Retransmits, ThinRetransmits};
use crate::{
    Dir, StreamId, VarInt,
    connection::streams::state::{get_or_insert_recv, get_or_insert_send},
    frame,
};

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

const BASE_QUANTUM: usize = 1464;
const MAX_DEFICIT: usize = 5 * BASE_QUANTUM;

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
        let stream = get_or_insert_recv(self.state.stream_receive_window, self.state.max_path_skew)(
            entry.get_mut(),
        );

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
            tracing::debug!(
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
            self.state
                .pending
                .push_new_pending(self.id, stream.priority);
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
            self.state
                .pending
                .push_new_pending(self.id, stream.priority);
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

        // Don't reopen an already-closed stream we haven't forgotten yet
        Ok(())
    }

    /// Set the priority of a stream
    ///
    /// Resets the scheduling order among streams with pending data.
    /// Results in immediate re-evaluation of which stream to write next. This
    /// may cause starvation of lower-priority streams if high-priority streams
    /// continuously have data to send.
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

        let old_priority = stream.priority;
        stream.priority = priority;

        // If the stream is currently in the pending queue, move it to the new priority queue
        if old_priority != priority && stream.is_pending() {
            self.state
                .pending
                .requeue_stream_priority(self.id, old_priority, priority);
        }

        self.state.pending.priority_round_robin_idx = 0;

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

    /// Set the anchor path for this stream.
    ////
    /// If set, the path scheduler will preferentially schedule this stream's data
    /// on the specified path.
    //// If not set, the stream has no path preference and may use any available path.
    pub fn set_anchor(&mut self, path_id: crate::PathId) -> Result<(), ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        if self.state.max_path_skew(self.id).is_none() {
            return Err(ClosedStream { _private: () });
        }
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(ClosedStream { _private: () })?;

        stream.anchor_path = Some(path_id);
        Ok(())
    }

    /// Get the current anchor path for this stream.
    ///
    /// Returns `None` if no anchor has been set.
    pub fn anchor(&mut self) -> Result<Option<crate::PathId>, ClosedStream> {
        let max_send_data = self.state.max_send_data(self.id);
        if self.state.max_path_skew(self.id).is_none() {
            return Err(ClosedStream { _private: () });
        }
        let stream = self
            .state
            .send
            .get_mut(&self.id)
            .map(get_or_insert_send(max_send_data))
            .ok_or(ClosedStream { _private: () })?;

        Ok(stream.anchor_path)
    }
}

/// A queue of streams with pending outgoing data, using Deficit Round Robin scheduling.
/// Streams are organized by priority level, with round-robin scheduling across priorities.
/// Within each priority level, streams are served in FIFO order.
struct PendingStreamsQueue {
    /// Map of priority level to queue of stream IDs at that priority
    streams: BTreeMap<i32, VecDeque<StreamId>>,
    /// Index for round-robin cycling through priority levels
    priority_round_robin_idx: usize,
    /// Base quantum in bytes for DRR scheduling. The actual quantum for each stream is calculated
    /// based on its priority relative to this base value.
    quantum: usize,
    /// Deficit counter per priority level for DRR scheduling
    /// All streams at the same priority share the same deficit pool
    priority_deficit: HashMap<i32, usize>,
    /// The next stream to write out. This is `Some` when `TransportConfig::send_fairness(false)` and writing a stream is
    /// interrupted while the stream still has some pending data. See `reinsert_pending()`.
    next: Option<(StreamId, i32)>,
}

impl PendingStreamsQueue {
    fn new() -> Self {
        Self {
            streams: BTreeMap::new(),
            priority_round_robin_idx: 0,
            quantum: BASE_QUANTUM,
            priority_deficit: HashMap::new(),
            next: None,
        }
    }

    /// Calculate the quantum (in bytes) for a stream based on its priority
    ///
    /// Uses a linear mapping: quantum = base_quantum × (1 + priority/200)
    /// This ensures:
    /// - Priority -100 (Bulk):    0.5× base (e.g., 750 bytes)
    /// - Priority 0 (Default):    1.0× base (e.g., 1500 bytes)
    /// - Priority 50 (Medium):    1.25× base (e.g., 1875 bytes)
    /// - Priority 100 (High):     1.5× base (e.g., 2250 bytes)
    ///
    /// All streams get at least 0.5× base quantum to ensure progress.
    fn calculate_quantum(&self, priority: i32) -> usize {
        // Calculate multiplier: 1 + priority/200, clamped to [0.5, 3.0]
        let multiplier = (1.0 + (priority as f64) / 200.0).clamp(0.5, 3.0);
        ((self.quantum as f64) * multiplier) as usize
    }

    /// Get the current deficit for a priority level
    /// On first access per round, initializes with the quantum for that priority
    fn get_priority_deficit(&mut self, priority: i32) -> usize {
        *self.priority_deficit.entry(priority).or_insert(0)
    }

    /// Update the deficit for a priority level after sending bytes
    fn update_priority_deficit(&mut self, priority: i32, bytes_sent: usize) {
        let deficit = self.priority_deficit.entry(priority).or_insert(0);
        *deficit = deficit.saturating_sub(bytes_sent);
    }

    fn new_round(&mut self) {
        for priority in self.priority_deficit.keys().cloned().collect::<Vec<_>>() {
            let quantum = self.calculate_quantum(priority);
            let deficit = self.priority_deficit.get_mut(&priority).unwrap();
            *deficit = deficit.saturating_add(quantum).min(MAX_DEFICIT);
        }
    }

    /// Push a pending stream ID with the given priority to the back of its priority queue
    fn push_pending(&mut self, id: StreamId, priority: i32) {
        self.streams
            .entry(priority)
            .or_insert_with(VecDeque::new)
            .push_back(id);
    }

    fn push_new_pending(&mut self, id: StreamId, priority: i32) {
        self.push_pending(id, priority);
        self.priority_deficit.entry(priority).or_insert(0);
    }

    /// Reinsert a stream that was pending and still contains unsent data.
    fn reinsert_pending(&mut self, id: StreamId, priority: i32) {
        assert!(self.next.is_none());

        self.next = Some((id, priority));
    }

    /// Peek at the next stream without removing it from the queue
    fn peek(&self) -> Option<(StreamId, i32)> {
        // Check pre-selected next stream first
        if let Some((id, priority)) = self.next {
            return Some((id, priority));
        }

        if self.streams.is_empty() {
            return None;
        }

        let num_priorities = self.streams.len();
        for offset in 0..num_priorities {
            let idx = (self.priority_round_robin_idx + offset) % num_priorities;

            if let Some((&priority, queue)) = self.streams.iter().rev().nth(idx) {
                if let Some(&stream_id) = queue.front() {
                    return Some((stream_id, priority));
                }
            }
        }

        None
    }

    /// Pop the next stream in round-robin order across priorities
    /// Returns the stream ID and its priority, or None if no streams are pending
    fn pop(&mut self) -> Option<(StreamId, i32)> {
        if self.next.is_some() {
            return self.next.take();
        }

        if self.streams.is_empty() {
            return None;
        }

        let num_priorities = self.streams.len();
        // Try to find a stream starting from current priority
        for offset in 0..num_priorities {
            let idx = (self.priority_round_robin_idx + offset) % num_priorities;

            // Get the priority at this index by iterating in reverse (highest first)
            if let Some((&priority, queue)) = self.streams.iter_mut().rev().nth(idx) {
                if let Some(stream_id) = queue.pop_front() {
                    // Clean up empty priority queues
                    if queue.is_empty() {
                        self.streams.remove(&priority);
                    }

                    return Some((stream_id, priority));
                }
            }
        }

        None
    }

    fn advance_priority(&mut self) {
        let num_priorities = self.streams.len();
        if num_priorities > 0 {
            // If the current index is beyond the valid range (can happen when a priority was removed),
            // wrap it back to ensure we continue the round-robin from the correct position
            if self.priority_round_robin_idx >= num_priorities {
                // If we were at or beyond the last position and a priority was removed,
                // wrap around to maintain round-robin semantics
                self.priority_round_robin_idx = num_priorities - 1;
            }

            self.priority_round_robin_idx = (self.priority_round_robin_idx + 1) % num_priorities;
        } else {
            self.priority_round_robin_idx = 0;
        }
    }

    /// Move a stream from one priority queue to another when its priority changes
    fn requeue_stream_priority(&mut self, id: StreamId, old_priority: i32, new_priority: i32) {
        // Remove the stream from the old priority queue
        if let Some(queue) = self.streams.get_mut(&old_priority) {
            if let Some(pos) = queue.iter().position(|&stream_id| stream_id == id) {
                queue.remove(pos);

                // Clean up empty priority queues
                if queue.is_empty() {
                    self.streams.remove(&old_priority);
                }
            }
        }

        // Add the stream to the new priority queue
        self.push_new_pending(id, new_priority);
    }

    fn clear(&mut self) {
        self.next = None;
        self.streams.clear();
    }

    fn iter(&self) -> impl Iterator<Item = (StreamId, i32)> + '_ {
        self.next.iter().copied().chain(
            self.streams
                .iter()
                .flat_map(|(&priority, queue)| queue.iter().map(move |&id| (id, priority))),
        )
    }

    fn len(&self) -> usize {
        self.streams.values().map(|q| q.len()).sum::<usize>() + self.next.is_some() as usize
    }

    #[cfg(test)]
    fn set_base_quantum(&mut self, base_quantum: usize) {
        self.quantum = base_quantum;
    }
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
