# MPQUIC scheduler redesign — design spec

**Date:** 2026-05-12 **Branch:** `cysec-mpquic` **Status:** design — pending writing-plans

## 1. Motivation

The current scheduler interface in `quinn-proto` (`scheduler::PacketScheduler`) is a single-method trait that receives a
freshly-built slice of `SchedulerPathInfo` DTOs on every transmit attempt:

```rust
pub trait PacketScheduler: Send + Sync + Debug {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId>;
}
```

This is insufficient for three reasons we want to address:

1. **No stateful schedulers.** Real MPQUIC research schedulers (BLEST, STMS, learning-based) need to observe per-packet
   feedback — sends, acks, losses — to maintain their own per-path statistics, decision history, or learned weights. A
   pure snapshot-in / decision-out trait cannot express that.
2. **Snapshot is too narrow.** The current `SchedulerPathInfo` carries a fixed bag of fields (`rtt`, `cwnd`,
   `in_flight`, `mtu`, `is_ready`, `data`). Expanding it (e.g., to carry `app_limited`, packet numbers, path status,
   pacing rate) means every scheduler revisits the struct.
3. **Per-call allocation.** `transmit/mod.rs::schedule_path` builds a `Vec<SchedulerPathInfo>` on every transmit
   attempt, walking all active paths and packaging metrics into a heap-allocated DTO.

The intent is to replace this with a `Controller`-shaped multi-method trait whose instances mirror per-path state via
lifecycle hooks and answer one decision query at the same call site as today.

## 2. Goals and non-goals

### Goals

- Replace `PacketScheduler` with a multi-method trait whose shape parallels `congestion::Controller`.
- Eliminate `SchedulerPathInfo` (no per-call DTO).
- Allow schedulers to maintain per-path state updated incrementally by events.
- Keep `quinn-proto` sans-I/O — `select` returns a decision; transmit logic owns side effects.
- Port the six existing schedulers (`round_robin`, `random`, `min_rtt`, `lower_rtt`, `ecf`, `pats`) to the new trait,
  with **ECF reworked to match the original paper** (Lim et al., CoNEXT 2017).
- Leave the priority-path bypass (PATH_CHALLENGE / pending ACK) at the call site; the scheduler does not see those.
- Module reorg confined to `quinn-proto/src/scheduler/`; no new crate; no public API surface beyond what was already
  exposed.

### Non-goals

- Sending the same packet on multiple paths (packet replication / redundancy). That would require changing how
  `Connection::poll_transmit` produces transmits and would risk pushing `quinn-proto` toward I/O. Out of scope.
- Letting the scheduler pick paths for PTO probes. PTO targeting stays path-bound.
- Letting the scheduler override the priority-path bypass.
- A side-by-side compatibility shim. Full breaking replacement of the old trait.
- Adding a `metrics()` method (qlog integration) right now — YAGNI, can be added later.
- Backwards compatibility with downstream consumers of the old trait. Downstream users update at the same time.

## 3. Architecture overview

One scheduler instance per `Connection`. The scheduler is a black-box state machine fed by lifecycle hooks called from
`Connection` at the same points where the congestion controller is notified today, plus path-existence events. It owns a
`PathMap<T>` of per-path mirrored state. At decision time the call site asks `select(ctx)` and gets back `Send(PathId)`,
`Wait(Instant)`, or `Idle`.

```text
┌──────────────────┐    on_path_*, on_sent,    ┌────────────────────┐
│   Connection     │ ─────────────────────────▶│ MultipathScheduler │
│   (transmit/ack/ │    on_ack, on_loss,       │  (one per conn,    │
│   loss paths)    │    on_cwnd_updated, …     │  owns PathMap<S>)  │
│                  │                            │                    │
│                  │◀─── select(ctx) ──────────│                    │
│                  │     SchedulerDecision      │                    │
└──────────────────┘                            └────────────────────┘
```

What's intentionally _not_ part of the scheduler trait:

- Priority-path bypass (`PATH_CHALLENGE`, pending ACKs) — handled in `transmit/mod.rs` before `select` is called.
- PTO probe path selection — stays path-bound.
- Handshake-phase path selection — handshake only uses `PathId::INITIAL`.

## 4. Trait surface

Located in `quinn-proto/src/scheduler/mod.rs`.

```rust
use crate::{Instant, PathId, RttEstimator};
use std::{fmt::Debug, sync::Arc};

/// Per-path status mirror, re-exported from the connection layer for scheduler use.
pub use crate::PathStatus;

/// What the scheduler returns from `select`.
pub enum SchedulerDecision {
    /// Send a packet on this path now.
    Send(PathId),
    /// Don't send now; ask again no earlier than this instant.
    Wait(Instant),
    /// Nothing schedulable right now.
    Idle,
}

/// What the caller wants to send. For data sends, carries per-path pending-byte counts
/// so schedulers can derive a faithful `k` (paper-style) without mirroring queue state.
pub enum TransmitIntent<'a> {
    /// Only control frames are pending. Any eligible path is usable.
    ControlOnly,
    /// Stream/datagram data is queued. Each entry is (path_id, pending_bytes_for_this_path).
    AnyData { paths: &'a [(PathId, u64)] },
}

pub struct SelectContext<'a> {
    pub now: Instant,
    pub intent: TransmitIntent<'a>,
}

/// Multipath scheduler. One instance per connection.
pub trait MultipathScheduler: Send + Sync + Debug {
    // -- Path lifecycle --
    fn on_path_added(&mut self, path_id: PathId, status: PathStatus, mtu: u16);
    fn on_path_validated(&mut self, path_id: PathId) {}
    fn on_path_status_changed(&mut self, path_id: PathId, status: PathStatus) {}
    fn on_path_abandoned(&mut self, path_id: PathId);

    // -- Network feedback --
    fn on_sent(&mut self, path_id: PathId, now: Instant, bytes: u64, pn: u64) {}
    fn on_ack(
        &mut self,
        path_id: PathId,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {}
    fn on_loss(&mut self, path_id: PathId, now: Instant, lost_bytes: u64) {}

    // -- Derived per-path state mirrors --
    fn on_cwnd_updated(&mut self, path_id: PathId, cwnd: u64) {}
    fn on_in_flight_updated(&mut self, path_id: PathId, in_flight: u64) {}
    fn on_mtu_updated(&mut self, path_id: PathId, mtu: u16) {}
    fn on_congested(&mut self, path_id: PathId, congested: bool) {}

    // -- Decision --
    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision;

    // -- Misc --
    fn clone_box(&self) -> Box<dyn MultipathScheduler>;
}

pub trait MultipathSchedulerFactory: Debug + Send + Sync {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler>;
}
```

### Notes on the surface

- **Default-empty methods** for everything except `on_path_added`, `on_path_abandoned`, `select`, `clone_box`. The four
  required methods are correctness invariants: the scheduler must know what paths exist, must be able to mark a path
  gone, must answer a query, and must clone.
- **`on_ack` carries `&RttEstimator`** so RTT and variance both flow through one call — no separate `on_rtt_updated`.
  ECF needs `rtt.get()` and `rtt.var()`; both are reachable from the estimator.
- **`on_in_flight_updated` is independent of `on_sent`/`on_ack`/`on_loss`** — schedulers don't reimplement byte
  accounting. Fired whenever `path.in_flight.bytes` changes.
- **`on_cwnd_updated` mirrors the real controller's `window()`** — ECF and PATS depend on the actual
  congestion-controller decision, not a scheduler-side estimate. Fired after every congestion-window mutation.
- **`app_limited` in `on_ack`** because some research schedulers (BLEST-style) suppress decisions when the app is
  limited.
- **`Send + Sync + Debug`** retained from the old trait.

### Why no per-call DTO

Removing `SchedulerPathInfo` is a stated requirement. The replacement is mirrored state in the scheduler:

- Per-path metrics (RTT, cwnd, in_flight, MTU, status, congested) live in the scheduler's own `PathMap<S>`, updated by
  the hooks above.
- `SelectContext` carries only what cannot be reasonably mirrored: `now`, `intent`, and per-path **pending-byte counts**
  in `AnyData`. Pending byte counts are queue state that mutates much faster than RTT/cwnd and we've decided not to
  mirror it via chatty events; instead the call site, which is already iterating paths for the priority-bypass check,
  includes the per-path byte count in the candidate slice it already has to build.
- `&[(PathId, u64)]` is a slice of pairs, not a struct of named per-path metric fields. It is the minimum information
  the scheduler cannot recover from mirrored state.

## 5. Module layout

```text
quinn-proto/src/scheduler/
├── mod.rs              # trait + decision/intent/context types + factory trait + re-exports
├── round_robin.rs
├── random.rs
├── min_rtt.rs
├── lower_rtt.rs
├── ecf.rs
└── pats.rs
```

Notes:

- The current top-level file `quinn-proto/src/scheduler.rs` is deleted; its contents move to `scheduler/mod.rs`.
- `quinn-proto/src/lib.rs` continues to expose `pub mod scheduler;`. Re-exports inside `mod.rs` remain the same set of
  types (with new names where they changed).
- `PathMap<T>` in `quinn-proto/src/connection/paths.rs:645` is promoted from `pub(super)` to `pub(crate)` so the
  scheduler module can use it. This does not add to the public API.

## 6. Event-wiring points in `Connection`

Each hook has a definite call site in `quinn-proto/src/connection/`. These are mostly side-by-side with existing
`Controller` notifications, so they will be straightforward to find and add.

| Hook                                              | Call site (function / module)                                                                                                                                          |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `on_path_added(id, status, mtu)`                  | (a) after `packet_scheduler = factory.build()` in `handle_peer_params` — loop over existing paths to seed. (b) When a new path is opened (`Paths::insert`-equivalent). |
| `on_path_validated(id)`                           | `Path::set_validated` (wherever `validated` flips to true).                                                                                                            |
| `on_path_status_changed(id, status)`              | Handler for `PATH_AVAILABLE` / `PATH_BACKUP` frames.                                                                                                                   |
| `on_path_abandoned(id)`                           | `abandon_path` / `PATH_ABANDON` send and recv handlers.                                                                                                                |
| `on_sent(id, now, bytes, pn)`                     | After a packet is finalized on that path in `transmit/mod.rs` — same place `Controller::on_sent` is called.                                                            |
| `on_ack(id, now, sent, bytes, app_limited, &rtt)` | Per-path branch of `on_ack_received` — same place `Controller::on_ack` is called.                                                                                      |
| `on_loss(id, now, lost_bytes)`                    | `detect_lost_packets` — same place `Controller::on_congestion_event` fires.                                                                                            |
| `on_cwnd_updated(id, cwnd)`                       | After every congestion-controller mutation: read `path.congestion.window()` and forward if changed.                                                                    |
| `on_in_flight_updated(id, in_flight)`             | After every `path.in_flight.bytes` mutation (send, ack, loss).                                                                                                         |
| `on_mtu_updated(id, mtu)`                         | In MTU-discovery `path.set_mtu`.                                                                                                                                       |
| `on_congested(id, congested)`                     | When `path.congested` flips.                                                                                                                                           |

The bootstrap when multipath is negotiated (currently `connection/mod.rs:4077`) is the most important non-trivial
wiring: after `factory.build()`, iterate all existing paths and call `on_path_added` for each, followed by any state
events (validated / status / cwnd / mtu) so the scheduler comes up fully synced.

## 7. Call site changes

`quinn-proto/src/connection/transmit/mod.rs::schedule_path` is replaced by a single fused pass that combines what
today's `priority_path` and `schedule_path` do separately.

Sketch:

```rust
fn pick_path(&mut self, now: Instant) -> Option<PathId> {
    let has_control = !self.conn.spaces[Epoch::Data]
        .pending
        .is_empty(&self.conn.streams);
    let mut paths_with_data: SmallVec<[(PathId, u64); 8]> = SmallVec::new();

    for (path_id, path) in self.conn.eligible_active_paths() {
        // priority bypass — challenges and pending ACKs short-circuit the scheduler
        if path.has_pending_challenge() || path.pending_acks() {
            return Some(path_id);
        }

        let pending = self.conn.streams.pending_data(path_id)
            + self.conn.datagrams.pending_data(path_id);
        if pending > 0 {
            paths_with_data.push((path_id, pending as u64));
        }
    }

    let scheduler = self.conn.packet_scheduler.as_mut()?;

    let intent = if !paths_with_data.is_empty() {
        TransmitIntent::AnyData { paths: &paths_with_data }
    } else if has_control {
        TransmitIntent::ControlOnly
    } else {
        return None;
    };

    match scheduler.select(SelectContext { now, intent }) {
        SchedulerDecision::Send(p) => Some(p),
        SchedulerDecision::Wait(_) | SchedulerDecision::Idle => None,
    }
}
```

Key changes vs today:

- Single combined iteration over the same path filter today's `schedule_path` uses
  (`self.conn.paths.iter().filter_map(|(id, p)| Some((id, p.data.active()?)))` excluding `abandoned_paths` and
  unvalidated paths) produces both the priority short-circuit and the candidate slice. The exact iteration helper
  (inline or a new `eligible_active_paths` method on `Connection`) is left to the implementation; the iteration set is
  the same one today's code already walks.
- No `Vec<SchedulerPathInfo>` allocation; only a `SmallVec<[(PathId, u64); 8]>` on the stack (heap only with >8 active
  paths).
- The "Available preferred over Backup" filter is **removed from the call site** and becomes the scheduler's
  responsibility — every scheduler has mirrored `PathStatus` per path and applies its own status policy. Reusable as a
  helper; see §10. Each ported scheduler in §8 applies this preference by default to match today's observable behaviour.
- `SchedulerDecision::Wait(_)` is treated identically to `Idle` at the call site for now — there's no pacing-style timer
  to register the wakeup against in the transmit hot path. Wakeup integration is a follow-up (§14).

## 8. Per-scheduler port plan

All six existing schedulers are reimplemented under the new trait. Implementations use `PathMap<S>` for per-path state
and a single fused-iteration pattern at decision time.

### 8.1 round_robin.rs

- State: `PathMap<RrPathState { status, validated, abandoned, congested, cwnd, in_flight, mtu }>` plus
  `last_path_id: Option<PathId>`.
- Hooks: `on_path_added/abandoned/validated/status_changed`, `on_cwnd_updated`, `on_in_flight_updated`,
  `on_mtu_updated`, `on_congested`.
- `select`: among eligible-and-ready paths, pick the smallest `PathId` strictly greater than `last_path_id`, wrapping.
  Prefers Available status over Backup (same policy as today's call-site filter, now inside the scheduler).
- Decision: `Send` if any ready candidate exists, else `Idle`.

### 8.2 random.rs

- State: `PathMap<RandPathState>` + `StdRng`.
- Hooks: same set as round_robin.
- `select`: collect eligible-ready ids into a `SmallVec`, prefer Available over Backup, then pick a random index from
  the surviving set. `RandomSchedulerConfig` keeps the seed/entropy options.

### 8.3 min_rtt.rs

- State: per-path mirror including `rtt: Duration` plus the standard lifecycle fields (`status`, `validated`,
  `abandoned`, `congested`, `cwnd`, `in_flight`, `mtu`).
- Hooks: `on_ack` reads `rtt.get()` and stores it; plus the standard lifecycle and cwnd/in_flight/mtu/congested hooks.
- `select`: among eligible-ready candidates, prefer Available over Backup, then pick the smallest `rtt`.

### 8.4 lower_rtt.rs

- Same as `min_rtt` but inverted preference (highest RTT among ready candidates) — left in place because it's used as a
  control/comparator scheduler in experiments. Applies Available-over-Backup preference identically.

### 8.5 ecf.rs

Reworked to match Lim et al., CoNEXT 2017, Algorithm 1.

- State: `PathMap<EcfPathState { rtt, rtt_var, cwnd, in_flight, mtu, status, congested, validated, abandoned }>` plus
  `waiting: bool` and `beta: f64`.
- Hooks: `on_ack` mirrors `rtt.get()` and `rtt.var()`; `on_cwnd_updated`, `on_in_flight_updated`, `on_mtu_updated`,
  `on_congested`, full path lifecycle.
- `select`:
  - For `ControlOnly`: prefer Available over Backup among eligible-ready paths, then pick lowest-RTT (no ECF
    arbitration).
  - For `AnyData { paths }`:
    - Single fused pass over the slice tracks:
      - `x_f` = lowest-RTT eligible path **in `paths`** (i.e., capable of draining queued bytes), regardless of cwnd
        headroom.
      - `x_s` = lowest-RTT ready path **in `paths`**.
      - Available-over-Backup preference is applied before RTT comparison (Backup paths are considered only if no
        Available is present).
    - `k_f = pending_bytes_for(x_f)` and `k_s = pending_bytes_for(x_s)` from the slice.
    - If `x_f == x_s`: `Send(x_s)`, clear `waiting`.
    - Otherwise apply paper inequalities with per-path `k`:
      - Inequality 1: `(1 + k_f / cwnd_f) * rtt_f < (1 + beta * waiting_int) * (rtt_s + delta)` where `waiting_int = 1`
        if `self.waiting` else `0`.
      - Inequality 2: `(k_s / cwnd_s) * rtt_s >= 2 * rtt_f + delta` where `delta = max(rtt_var_f, rtt_var_s)`.
      - If both hold: set `waiting = true`, return `Wait(now + rtt_f)`.
    - Otherwise clear `waiting` and `Send(x_s)`.
  - If no ready candidate at all but `x_f` exists congested: `Wait(now + rtt_f)`.
- `clone_box` clones the `PathMap` (cheap; each `EcfPathState` is plain POD-ish data).

The critical change from the current `ecf.rs`: `k` is per-path (drawn from the `AnyData` slice) rather than reusing
`x_s.data` for both inequalities, and both `x_f` and `x_s` are constrained to paths that can carry the queued data (the
slice), so the algorithm respects MPQUIC stream-to-path pinning.

### 8.6 pats.rs

- State: per-path mirror including `rtt`, `cwnd`, `in_flight`, `mtu`, plus the standard lifecycle fields.
- `select`: among candidates, prefer Available over Backup. For each remaining candidate, compute `t_wait = 0` if
  `cwnd - in_flight >= mtu` else `rtt`; PAT = `t_wait + rtt/2`. Pick smallest PAT; if that path is ready, `Send(it)`; if
  not, `Idle` (matches current behaviour of preferring to wait for the predicted-fastest path rather than degrade to a
  slower one).

## 9. `TransportConfig` integration

`config::TransportConfig::packet_scheduler: Option<Arc<dyn PacketSchedulerFactory + Send + Sync>>` →
`Option<Arc<dyn MultipathSchedulerFactory + Send + Sync>>`. The builder method signature changes type but keeps the same
name and shape. Downstream user code that constructs `RoundRobinSchedulerConfig` etc. continues to work; the factory
trait being renamed is the only breaking change at config level.

## 10. Helpers and conventions

- **`PathMap<T>`** is the canonical container in every scheduler — promoted to `pub(crate)` for that purpose.
- **Status preference**: today's call-site filter "Available preferred over Backup" moves into each scheduler. To keep
  the six ports concise we add a small reusable helper in `scheduler/mod.rs`:

  ```rust
  pub(super) fn prefer_available<'a, S, F>(
      paths: impl Iterator<Item = (PathId, &'a S)> + Clone,
      status: F,
  ) -> impl Iterator<Item = (PathId, &'a S)>
  where
      S: 'a,
      F: Fn(&S) -> PathStatus + Copy,
  ```

  Two-pass: yields entries whose `status(state)` is `Available` if any exist, else yields all. Each scheduler is free to
  ignore this helper and apply its own status policy.

- **Control sends**: there is no `select_control` method on the trait. Each scheduler's `select` matches on `ctx.intent`
  and handles `ControlOnly` inline (typically: prefer-Available + lowest-RTT-ready). A free helper
  `pub(super) fn pick_any_ready<S>(...)` in `scheduler/mod.rs` factors the common case so impls don't duplicate.

## 11. Testing strategy

### Unit tests per scheduler

In each `scheduler/*.rs`, a `#[cfg(test)] mod tests` block. Each test:

1. Constructs the scheduler via its factory.
2. Plays an event sequence: `on_path_added(0, …)`, `on_path_validated(0)`, `on_cwnd_updated(0, …)`, etc.
3. Calls `select(...)` and asserts the decision.

For ECF specifically: cases that exercise both paper inequalities, hysteresis flip-flop, the `x_f == x_s` early return,
and the `x_f congested + no candidate ready` wait branch. Reference numeric values are computed by hand from the paper
formulas so test assertions are tied to the algorithm, not to the implementation.

### Trait-conformance helper

In `scheduler/mod.rs` under `#[cfg(test)]`: a fixture that

- creates one scheduler from any factory,
- plays a canonical timeline of events,
- after every `select` call asserts the returned `PathId` is in the candidate slice (catches "scheduler returned a path
  it doesn't know about").

Each scheduler's unit tests invoke this fixture to share coverage of basic invariants.

### Integration tests

Add cases in `quinn-proto/src/tests/multipath.rs` (or a new sibling) that drive a full `Connection` end-to-end with each
scheduler. The existing multipath test harness uses simulated paths with controllable RTT/loss; we add at minimum:

- one test per scheduler proving it makes progress in a typical 2-path scenario,
- one test for ECF specifically verifying that on `(fast, congested) + (slow, free)`, the connection eventually uses the
  fast path once it frees up, matching the paper's intended behaviour.

## 12. Invariants and lifecycle ordering

The trait imposes the following invariants on callers:

- `on_path_added(id, …)` MUST be the first event for any `id`. Subsequent events for that id are well-defined only after
  `on_path_added`.
- `on_path_abandoned(id)` MUST be the last event for that id (no later state mutations). The scheduler is free to keep
  the path's state internally or drop it.
- `on_sent / on_ack / on_loss / on_cwnd_updated / on_in_flight_updated / on_mtu_updated / on_congested / on_path_validated / on_path_status_changed`
  MUST only be fired between `on_path_added` and `on_path_abandoned`.
- `select` MAY be called at any time after at least one `on_path_added`.
- `clone_box` MAY be called at any time; the clone observes the same state and same lifecycle invariants going forward
  (but receives no events from the original after the split).

Schedulers MAY return `Send(PathId)` only for path ids they have observed via `on_path_added` and not seen via
`on_path_abandoned`. Additionally:

- Under `TransmitIntent::AnyData { paths }`: the returned id MUST be in `paths`. The slice is the call site's
  authoritative statement of which paths can carry the queued bytes; choosing outside it would attempt to send data on a
  path that has nothing pinned to it.
- Under `TransmitIntent::ControlOnly`: the returned id MAY be any eligible path the scheduler knows about (no slice
  constraint, since the caller has nothing path-specific to send).

The call site treats violations of either rule as a programmer bug; the trait-conformance helper enforces both
invariants under test.

## 13. Migration

All in a single change set. There is no compat shim; deprecation aliases are not introduced.

1. Promote `PathMap<T>` from `pub(super)` to `pub(crate)`.
2. Delete `quinn-proto/src/scheduler.rs` (old top-level file).
3. Create `quinn-proto/src/scheduler/mod.rs` with the new trait, types, and re-exports.
4. Add the six scheduler impl files under `scheduler/`.
5. Change `TransportConfig::packet_scheduler` type.
6. Replace `schedule_path` and `priority_path` callers in `transmit/mod.rs` with the fused `pick_path`.
7. Wire each `on_*` hook at the call sites listed in §6.
8. Update `quinn-proto/src/tests/` to use new factory names where they changed.

The `quinn` (high-level) crate's re-export of scheduler config types follows mechanically. No public API is added that
wasn't there before; types are renamed and the underlying trait shape changes.

## 14. Open follow-ups (post-merge)

- Hook `SchedulerDecision::Wait(Instant)` into the connection's timer so the transmit loop is re-polled at the requested
  instant. For the initial change set, `Wait` is treated as `Idle` and we rely on existing send-loop wake events.
- Add `metrics()` to the trait once qlog scheduler events are defined.
- Investigate a per-path `app_limited` mirror as part of `on_ack` consumers — currently `app_limited` is provided but
  not mirrored anywhere by the ported schedulers.
- Add at least one history-aware scheduler (e.g., BLEST) as a real exercise of the lifecycle hooks once the redesign
  lands.
