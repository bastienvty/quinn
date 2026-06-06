//! The send round — the single-threaded coordinator that makes parallel per-path emit safe.
//!
//! All cross-path coordination happens here, once, before any packet is built. The coordinator
//! partitions a round's work into **disjoint** per-path [`PathSendJob`]s; the subsequent per-path
//! emit ([`PathConn::emit`]) then touches only its own state plus a read-only [`ConnCore`], so it
//! needs no locking and is the unit Phase B parallelizes.
//!
//! Frame partitioning (the "how do you not double-send connection-scoped frames" question):
//! - **Stream data:** disjoint byte ranges per path; the shared `unsent` cursor and `data_sent`
//!   (connection flow control) advance exactly once, here.
//! - **Path-bound frames** (ACK / probe / PING / challenge / response): inherently per-path; live
//!   in each `PathConn` and are forced in via [`PathObligations::must_emit`] *before* the
//!   congestion gate, which is what replaces the old `priority_path` bypass and prevents the
//!   flow-control deadlock.
//! - **Connection-scoped control** (MAX_DATA, NEW/RETIRE_CID, PATH_ABANDON, PATH_STATUS, …):
//!   strategy 2 — drained serially onto ONE carrier path's job here, so they are never duplicated
//!   and there is no per-path under-fill reconcile to get wrong. (The `PathSendJob.control` field
//!   + a reconcile path remain available for strategy 1 if ever needed.)

use std::num::NonZeroUsize;

use super::path_conn::{PathObligations, PathSendJob};
use super::scheduler::RttView;
use super::{Connection, PathWeight, SchedulerPathInfo};
use crate::conn::paths::{PathId, PathMap};
use crate::packet::Epoch;
use crate::{Instant, Transmit};

/// A planned send round: disjoint per-path jobs, consumed one datagram at a time by `poll_transmit`.
#[derive(Default)]
pub(super) struct SendPlan {
    /// Disjoint per-path jobs for this round, in emission order.
    pub(super) jobs: Vec<(PathId, PathSendJob)>,
    /// The path carrying this round's connection-scoped control frames (strategy 2).
    pub(super) carrier: Option<PathId>,
    /// Index of the next job to emit.
    pub(super) next: usize,
}

impl Connection {
    /// Coordinator pass (serial). Partition this round's work into disjoint per-path jobs.
    ///
    /// This is the only place shared send state is mutated in a round: the scheduler runs, stream
    /// byte ranges are reserved, the `unsent`/`data_sent` cursors advance, control frames are
    /// drained onto the carrier, and sequence numbers / key-phase budget are allocated.
    fn plan_round(&mut self, now: Instant, max_datagrams: NonZeroUsize) -> SendPlan {
        let (core, paths) = self.split();
        let side = core.side;

        // 0. (later) key-phase / confidentiality-limit budget for this round, moved out of the
        //    per-packet builder so per-path emit never mutates shared key state.
        //    core.plan_key_phase(now);

        // 1. Gather candidate paths + per-path metrics. Backup and not-ready paths are kept in the
        //    set — the scheduler decides — unlike the old pre-filter that hid them from ECF/PATS.
        let mut infos: Vec<SchedulerPathInfo> = Vec::new();
        for (id, path) in paths.iter() {
            let Some(m) = path.state.metrics(side) else {
                continue; // pending path: no network-level state yet
            };
            infos.push(SchedulerPathInfo {
                path_id: id,
                rtt: RttView {
                    smoothed: m.smoothed_rtt,
                    min: m.min_rtt,
                },
                cwnd: m.cwnd,
                in_flight: m.in_flight,
                mtu: m.mtu,
                // TODO: real pacer lookahead; approximate by spare window for now.
                pacing_budget: m.cwnd.saturating_sub(m.in_flight),
                // TODO: accurate per-path backlog once disjoint reservation lands; today's
                // pending_data over-counts a stream fanned across paths.
                backlog: core.streams.pending_data(id) as u64,
                is_backup: m.is_backup,
                is_ready: m.is_ready,
            });
        }

        // 2. Weight the paths (placement policy only; obligations in step 3 guarantee liveness, so
        //    weighting can never starve recovery/ACK traffic).
        let mut weights = vec![PathWeight::default(); infos.len()];
        if let Some(scheduler) = core.scheduler.as_mut() {
            scheduler.weigh(&infos, &mut weights);
        }

        // 3. Per-path obligations are read per path below (forced even at weight 0).
        // 4. Reserve DISJOINT stream byte ranges proportional to weights. TODO: the byte-carving
        //    over the shared SendBuffer is the next subsystem; until it lands a round carries only
        //    obligations + connection-scoped control (slices stay empty, so no new stream data).

        // 5. Carrier: the highest-weight path, else the first path with a pending obligation.
        let carrier = infos
            .iter()
            .zip(weights.iter())
            .filter(|(_, w)| w.0 > 0)
            .max_by_key(|(_, w)| w.0)
            .map(|(info, _)| info.path_id)
            .or_else(|| {
                infos.iter().find_map(|info| {
                    paths
                        .get(info.path_id)
                        .filter(|p| p.obligations().must_emit())
                        .map(|_| info.path_id)
                })
            });

        // Drain the connection-scoped (any-path) control pool onto the carrier (strategy 2). The
        // coordinator owns `&mut core`, so the pool mutation happens here once, not in per-path emit.
        let mut carrier_control = Vec::new();
        if carrier.is_some() {
            let (lmax, rmax) = (core.local_max_path_id, core.rem_max_path_id.unwrap_or_default());
            core.spaces[Epoch::Data].drain_carrier_control(&mut carrier_control, lmax, rmax);
            // Connection/stream flow-control updates (MAX_DATA / MAX_STREAM_DATA) — the windows the
            // receiver advertises, including those raised by credit-on-receipt. Needs `core.streams`
            // (disjoint from `core.spaces`), so it can't live inside `drain_carrier_control`.
            core.streams
                .draw_flow_control_frames(&mut core.spaces[Epoch::Data].pending, &mut carrier_control);
        }

        // 6. Assemble per-path jobs for paths that have data weight, an obligation, or carry control.
        let _ = (now, max_datagrams);
        // Conservative per-packet headroom left for header + AEAD tag + obligation/control frames
        // when drawing stream data (v0; the range-based reservation will size this precisely).
        const STREAM_HEADROOM: usize = 160;
        let mut jobs = Vec::new();
        for (info, weight) in infos.iter().zip(weights.iter()) {
            let id = info.path_id;
            let obligations = paths.get(id).map(|p| p.obligations()).unwrap_or_default();
            let is_carrier = carrier == Some(id);
            let control = if is_carrier {
                std::mem::take(&mut carrier_control)
            } else {
                Vec::new()
            };
            // Draw stream data for paths the scheduler weighted, leaving headroom for the other
            // frames this path will also carry. v0 draws one packet's worth per path per round
            // (aggregation across streams); within-stream splitting + reinjection is the range-based v1.
            let stream_bytes = if weight.0 > 0 {
                let payload = (info.mtu as usize)
                    .saturating_sub(STREAM_HEADROOM)
                    .saturating_sub(control.len());
                let mut sb = Vec::new();
                if payload > 0 {
                    core.streams.draw_stream_frames(id, payload, &mut sb);
                }
                sb
            } else {
                Vec::new()
            };
            // Only emit on this path if it actually has something this round: stream data, a
            // path-bound obligation (ACK/probe/challenge), or connection-scoped control to carry. A
            // weighted-but-empty path produces nothing, which is what lets `poll_transmit` recognize
            // an idle connection instead of spinning out empty packets.
            if stream_bytes.is_empty() && !obligations.must_emit() && control.is_empty() {
                continue;
            }
            jobs.push((
                id,
                PathSendJob {
                    budget_bytes: info.pacing_budget.min(u32::MAX as u64) as u32,
                    stream_bytes,
                    obligations,
                    carrier: is_carrier,
                    control,
                },
            ));
        }

        SendPlan {
            jobs,
            carrier,
            next: 0,
        }
    }

    /// Emit the next datagram to send, or `None` when the connection is idle. The fan-out point.
    ///
    /// Sans-io: yields one `Transmit` per call. Work is planned a *round* at a time (one datagram per
    /// path); this drains the current round path-by-path, and when a round is exhausted it plans the
    /// next one, continuing until a freshly planned round has no work — only then returning `None`.
    /// So a caller drives the connection with `while let Some(t) = poll_transmit(..) { ... }` and it
    /// drains all pending data across as many rounds as needed. In Phase B the per-path `emit` calls
    /// run concurrently within a round instead of in this loop.
    pub fn poll_transmit(
        &mut self,
        now: Instant,
        max_datagrams: NonZeroUsize,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        // Closing: emit exactly one CONNECTION_CLOSE on the first path, then go silent. (While
        // closed the close is re-queued in response to each inbound packet, so `core.close` may be
        // set again by the receive path.)
        if self.core.state.is_closed() {
            if !self.core.close {
                return None;
            }
            let close = self.core.state.close_frame()?;
            let (core, paths) = self.split();
            core.close = false;
            let id = paths.iter().next().map(|(id, _)| id)?;
            return paths.get_mut(id).and_then(|p| p.emit_close(core, &close, buf));
        }

        // Computed once up front (it borrows `self` whole) so the per-emit idle refresh below can run
        // inside the `split` borrow. Paths don't change within a single poll.
        let pto_max = self.pto_max();
        loop {
            // Plan a fresh round if the current one is fully drained. An empty plan means there is
            // nothing left to send right now: the connection is idle.
            if self.plan.jobs.is_empty() {
                self.plan = self.plan_round(now, max_datagrams);
                if self.plan.jobs.is_empty() {
                    return None;
                }
            }

            // Drain the round one path at a time. Each iteration emits one path's datagram touching
            // only that `PathConn` + an immutable `ConnCore`, so Phase B runs these concurrently.
            while self.plan.next < self.plan.jobs.len() {
                let (id, job) = self.plan.jobs[self.plan.next].clone();
                self.plan.next += 1;
                let (core, paths) = self.split();
                if let Some(out) = paths.get_mut(id).and_then(|p| p.emit(&job, core, buf, now)) {
                    // Refresh the idle timer once per round-trip on send (the `permit` is set on
                    // receipt and consumed here). TODO: gate on the packet being ack-eliciting.
                    if core.permit_idle_reset {
                        core.reset_idle_timeout(now, pto_max);
                        core.permit_idle_reset = false;
                    }
                    return Some(out);
                }
            }

            // Round drained: reconcile and clear it, then loop to plan the next round.
            self.reconcile_round();
            self.plan = SendPlan::default();
        }
    }

    /// Post-round serial merge: fold per-path stat deltas into `core`, advance any shared counters,
    /// and (strategy 1 only) return control frames the carrier could not fit to the pool. With
    /// strategy 2 the carrier emits control inline, so this is just stats + counter folding.
    fn reconcile_round(&mut self) {
        // Phase A is single-threaded: per-path stats and counters are updated inline in `emit`
        // (`PathState::record_sent`), so there are no deferred per-path deltas to fold here yet.
        // Connection-level stat aggregation and the strategy-1 control-frame return land with the
        // Phase B parallel execution model.
    }
}
