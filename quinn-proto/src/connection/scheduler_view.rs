//! Read-only view of connection state offered to packet schedulers
//!
//! The view is a lens, not a snapshot. It borrows the connection's internals and
//! every signal is a method that reaches through a borrow on demand, so unused
//! signals cost nothing and new signals are added as methods without breaking
//! existing schedulers.

use crate::congestion::Controller;
use crate::connection::RateSampler;
use crate::connection::datagrams::DatagramState;
use crate::connection::paths::{PathData, PathMap, PathState};
use crate::connection::steering::Steering;
use crate::connection::streams::StreamsState;
use crate::scheduler::ScheduleDecision;
use crate::{Instant, PathId, RttEstimator, Side, StreamId};

/// Read-only lens over the paths a scheduler may choose between
///
/// Contains only policy-eligible candidates: validated, non-abandoned paths of
/// the preferred status tier, minus the current poll's exclusions, each with
/// something to send. Construction copies nothing.
pub struct PathsView<'a> {
    candidates: &'a [PathId],
    paths: &'a PathMap<PathState>,
    streams: &'a StreamsState,
    datagrams: &'a DatagramState,
    steering: &'a Steering,
    side: Side,
    max_segments: usize,
}

impl<'a> PathsView<'a> {
    pub(in crate::connection) fn new(
        candidates: &'a [PathId],
        paths: &'a PathMap<PathState>,
        streams: &'a StreamsState,
        datagrams: &'a DatagramState,
        steering: &'a Steering,
        side: Side,
        max_segments: usize,
    ) -> Self {
        Self {
            candidates,
            paths,
            streams,
            datagrams,
            steering,
            side,
            max_segments,
        }
    }

    /// Number of candidate paths
    pub fn len(&self) -> usize {
        self.candidates.len()
    }

    /// Whether there are no candidates
    pub fn is_empty(&self) -> bool {
        self.candidates.is_empty()
    }

    /// Iterate over the candidate paths
    pub fn iter(&self) -> impl Iterator<Item = PathView<'_>> + '_ {
        self.candidates
            .iter()
            .filter_map(move |&id| self.view_of(id))
    }

    /// Point lookup of a candidate, for schedulers that keep their own index
    pub fn get(&self, id: PathId) -> Option<PathView<'_>> {
        if !self.candidates.contains(&id) {
            return None;
        }
        self.view_of(id)
    }

    fn view_of(&self, id: PathId) -> Option<PathView<'_>> {
        let data = self.paths.get(id)?.data.active()?;
        Some(PathView {
            id,
            data,
            view: self,
        })
    }

    /// Wake-up the connection derives for [`ScheduleDecision::NoPath`]
    ///
    /// Returns [`ScheduleDecision::Defer`] at the earliest pacer release among
    /// paths that have window headroom, else [`ScheduleDecision::Blocked`].
    pub(super) fn defer_hint(&self, now: Instant) -> ScheduleDecision {
        let timeout = self
            .iter()
            .filter(|p| p.cwnd() >= p.bytes_in_flight() + u64::from(p.mtu()))
            .filter_map(|p| p.pacer_ready_at(now))
            .min();
        match timeout {
            Some(at) => ScheduleDecision::Defer(at),
            None => ScheduleDecision::Blocked,
        }
    }
}

/// Read-only lens over one candidate path
#[derive(Clone, Copy)]
pub struct PathView<'a> {
    id: PathId,
    data: &'a PathData,
    view: &'a PathsView<'a>,
}

impl<'a> PathView<'a> {
    /// This path's identifier
    pub fn path_id(&self) -> PathId {
        self.id
    }

    /// RTT estimator with smoothed RTT and variance
    pub fn rtt(&self) -> &'a RttEstimator {
        &self.data.rtt
    }

    /// Current congestion window in bytes
    pub fn cwnd(&self) -> u64 {
        self.data.congestion.window()
    }

    /// Bytes currently in flight
    pub fn bytes_in_flight(&self) -> u64 {
        self.data.in_flight.bytes
    }

    /// Current path MTU
    pub fn mtu(&self) -> u16 {
        self.data.current_mtu()
    }

    /// Upper bound in bytes of one GSO batch on this path
    pub fn max_batch_bytes(&self) -> u64 {
        self.view.max_segments as u64 * u64::from(self.data.current_mtu())
    }

    /// Whether the path is in persistent congestion avoidance
    pub fn congested(&self) -> bool {
        self.data.congested
    }

    /// Earliest time the path's pacer admits one MTU-sized packet
    ///
    /// `None` means the pacer admits a packet immediately.
    pub fn pacer_ready_at(&self, now: Instant) -> Option<Instant> {
        let mtu = self.data.current_mtu();
        self.data
            .congestion
            .ready_at(self.data.rtt.get(), u64::from(mtu), mtu, now)
    }

    /// Whether the path can admit one more MTU-sized packet right now
    ///
    /// Combines the congestion flag, window headroom, and pacer admission.
    pub fn is_sendable(&self, now: Instant) -> bool {
        !self.congested()
            && self.cwnd() >= self.bytes_in_flight() + u64::from(self.mtu())
            && self.pacer_ready_at(now).is_none()
    }

    /// Latest measured delivery rate in bytes per second
    pub fn delivery_rate(&self) -> u64 {
        self.data.rate_sampler.delivery_rate()
    }

    /// Whether the latest delivery sample was taken while app-limited
    pub fn app_limited(&self) -> bool {
        self.data.rate_sampler.is_app_limited()
    }

    /// Packet-timed round trip counter, diffable for per-round logic
    pub fn round(&self) -> u64 {
        self.data.rate_sampler.round()
    }

    /// Bytes delivered by the current ack round
    pub fn round_delivered(&self) -> u64 {
        self.data.rate_sampler.round_delivered()
    }

    /// Bytes lost in the current ack round
    pub fn round_lost(&self) -> u64 {
        self.data.rate_sampler.round_lost()
    }

    /// Total bytes delivered on this path, monotonic
    pub fn total_delivered(&self) -> u64 {
        self.data.rate_sampler.total_delivered()
    }

    /// Total bytes lost on this path, monotonic
    pub fn total_lost(&self) -> u64 {
        self.data.rate_sampler.total_lost()
    }

    /// Restart-after-idle generation reported by the controller, 0 if untracked
    pub fn idle_restart_generation(&self) -> u64 {
        self.controller().idle_restart_generation()
    }

    /// Whether the path's effective status is Backup
    pub fn is_backup(&self) -> bool {
        self.data.is_backup(self.view.side)
    }

    /// Whether any stream or datagram payload is queued for this path
    pub fn has_backlog(&self) -> bool {
        self.view
            .streams
            .can_send_stream_data(self.view.steering, self.id)
            || self.view.datagrams.has_pending(self.view.steering, self.id)
    }

    /// Exact queued payload bytes reachable on this path
    ///
    /// Walks every pending stream, so prefer [`Self::has_backlog`] when only
    /// presence matters.
    pub fn backlog_bytes(&self) -> u64 {
        (self.view.streams.pending_data(self.view.steering, self.id)
            + self
                .view
                .datagrams
                .pending_data(self.view.steering, self.id)) as u64
    }

    /// The path's congestion controller
    pub fn controller(&self) -> &'a dyn Controller {
        self.data.congestion.controller()
    }

    /// The path's delivery rate sampler
    pub fn rate_sampler(&self) -> &'a RateSampler {
        &self.data.rate_sampler
    }

    /// Pending streams reachable on this path
    pub fn pending_streams(&self) -> impl Iterator<Item = PendingStreamView> + '_ {
        self.view
            .streams
            .pending_streams_on(self.view.steering, self.id)
            .map(|(id, priority, queued_bytes)| PendingStreamView {
                id,
                priority,
                queued_bytes,
            })
    }

    /// Datagram queue totals for this path
    pub fn datagram_queue(&self) -> DatagramQueueView {
        let (len, bytes) = self.view.datagrams.queue_stats(self.view.steering, self.id);
        DatagramQueueView { len, bytes }
    }
}

/// A pending stream as visible to a scheduler
#[derive(Debug, Clone, Copy)]
pub struct PendingStreamView {
    id: StreamId,
    priority: i32,
    queued_bytes: u64,
}

impl PendingStreamView {
    /// The stream's identifier
    pub fn id(&self) -> StreamId {
        self.id
    }

    /// The stream's application-set priority
    pub fn priority(&self) -> i32 {
        self.priority
    }

    /// Bytes queued for transmission on the stream
    pub fn queued_bytes(&self) -> u64 {
        self.queued_bytes
    }
}

/// Datagram queue totals as visible to a scheduler
#[derive(Debug, Clone, Copy)]
pub struct DatagramQueueView {
    len: usize,
    bytes: usize,
}

impl DatagramQueueView {
    /// Number of queued datagrams
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the queue is empty
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total queued payload bytes
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}
