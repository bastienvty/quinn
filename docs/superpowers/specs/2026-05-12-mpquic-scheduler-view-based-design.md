# MPQUIC scheduler redesign — view-based design spec

**Date:** 2026-05-12 **Branch:** `feat/mp-scheduler-redesign` (worktree under `.worktrees/`) **Status:** design —
pending writing-plans **Supersedes:** `2026-05-12-mpquic-scheduler-redesign-design.md` (hook-mirrored design, rejected
after review — see §15)

## 1. Motivation

The current scheduler interface in `quinn-proto` (`scheduler::PacketScheduler`) is a single-method trait that receives a
freshly-allocated `Vec<SchedulerPathInfo>` on every transmit attempt:

```rust
pub trait PacketScheduler: Send + Sync + Debug {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId>;
}
```

Three problems with this shape:

1. **No stateful schedulers.** Research-grade MPQUIC schedulers (BLEST, STMS, learning-based) need per-packet feedback —
   sends, acks, losses — to maintain decision history. A pure snapshot-in / decision-out interface cannot express that.
2. **DTO is rigid.** `SchedulerPathInfo` packages a fixed bag of fields (`rtt`, `cwnd`, `in_flight`, `mtu`, `is_ready`,
   `data`). Adding a field (status, pacing rate, app-limited) revisits every scheduler.
3. **Per-call allocation.** `transmit/mod.rs::schedule_path` builds a `Vec<SchedulerPathInfo>` every transmit attempt.

The replacement gives schedulers a _live_ borrowed view of path state at decision time — no per-call DTO — plus opt-in
feedback hooks for the schedulers that need per-packet history.

## 2. Goals and non-goals

### Goals

- Replace `PacketScheduler` with a multi-method trait that:
  - takes a live `&dyn PathView` at decision time (no per-path DTO),
  - exposes optional `on_sent` / `on_ack` / `on_loss` / `on_path_added` / `on_path_abandoned` hooks for schedulers
    accumulating per-packet state,
  - stays object-safe so `Box<dyn MultipathScheduler>` and `Arc<dyn MultipathSchedulerFactory>` keep working at the
    config and connection storage layer.
- Eliminate `SchedulerPathInfo`.
- Keep `quinn-proto` sans-I/O.
- Port all six existing schedulers (`round_robin`, `random`, `min_rtt`, `lower_rtt`, `ecf`, `pats`) to the new trait,
  with **ECF reworked from the original paper** (Lim et al., CoNEXT 2017) and using per-path `k` derived from MPQUIC
  stream-to-path pinning.
- Priority-path bypass (PATH_CHALLENGE / pending ACKs) stays at the call site — the scheduler is not consulted for
  those.
- Reorganization confined to `quinn-proto/src/scheduler/` plus one new small file inside `connection/` for the view
  implementation. No new crate. No public API surface beyond what was already exposed.

### Non-goals

- Sending the same packet on multiple paths (redundancy / replication). Would push `quinn-proto` toward I/O. Out of
  scope.
- PTO probe path selection by the scheduler. Stays path-bound.
- Compatibility shim for the old trait. Full breaking replacement.
- `metrics()` method / qlog integration. YAGNI.
- Mirroring per-path metrics inside scheduler instances. Explicitly rejected — schedulers read live metrics on demand
  via `PathView`. See §15.

## 3. Architecture overview

One scheduler instance per `Connection`. At each transmit attempt the call site:

1. Iterates active paths once to (a) apply priority bypass (challenges / pending ACKs short-circuit the scheduler) and
   (b) collect `(PathId, pending_bytes)` for paths with queued data.
2. If a candidate set or any control frames remain, constructs a `ConnectionPathView<'_>` that borrows the connection's
   live path state and hands it to `scheduler.select(SelectContext { now, intent, paths: &view })`.
3. Acts on the returned `SchedulerDecision::{Send, Wait, Idle}`.

Schedulers do **not** maintain a `PathMap` shadow of cwnd / in_flight / mtu / rtt / status. They read live values on
demand from `PathView`. The only state on the scheduler is what's intrinsic to its algorithm: `last_path_id` for
round-robin, `waiting` for ECF, an RNG for random, history buffers for future stateful schedulers.

Stateful schedulers opt into per-packet feedback by overriding `on_sent` / `on_ack` / `on_loss`. Path lifecycle is
exposed as `on_path_added` / `on_path_abandoned`. All these hooks have empty default bodies — the six existing
schedulers override none of them.

```text
┌────────────────────────┐   select(ctx with &dyn PathView)    ┌────────────────────┐
│   Connection           │ ────────────────────────────────────▶│ MultipathScheduler │
│   (transmit / poll)    │                                      │ (one per conn)     │
│                        │ ◀── SchedulerDecision ───────────────│                    │
│                        │                                      │                    │
│   path open / abandon  │── on_path_added/on_path_abandoned ──▶│                    │
│   send / ack / loss    │── on_sent / on_ack / on_loss ───────▶│                    │
└────────────────────────┘                                      └────────────────────┘
                              (lifecycle + feedback hooks are
                               opt-in; default impls are no-ops)
```

## 4. Trait surface — `scheduler/mod.rs`

```rust
use crate::{Instant, PathId, RttEstimator};
use std::{fmt::Debug, sync::Arc};

pub use crate::connection::PathStatus;   // re-export of PathStatusType

/// Live, borrowed view of the connection's per-path state, queried by schedulers
/// at decision time. The concrete impl (`ConnectionPathView`) lives inside
/// `connection/` and is constructed on the stack once per `select` call.
/// There are no per-path DTOs; every accessor reads live `PathData`.
pub trait PathView {
    fn iter_eligible(&self) -> Box<dyn Iterator<Item = PathId> + '_>;
    fn rtt       (&self, id: PathId) -> &RttEstimator;
    fn cwnd      (&self, id: PathId) -> u64;
    fn in_flight (&self, id: PathId) -> u64;
    fn mtu       (&self, id: PathId) -> u16;
    fn status    (&self, id: PathId) -> PathStatus;
    fn congested (&self, id: PathId) -> bool;
}

pub enum SchedulerDecision {
    Send(PathId),
    Wait(Instant),
    Idle,
}

pub enum TransmitIntent<'a> {
    /// Only control frames pending; any eligible path is usable.
    ControlOnly,
    /// Stream/datagram data queued; each entry is (path_id, pending_bytes_for_this_path).
    AnyData { paths: &'a [(PathId, u64)] },
}

pub struct SelectContext<'a> {
    pub now: Instant,
    pub intent: TransmitIntent<'a>,
    pub paths: &'a dyn PathView,
}

pub trait MultipathScheduler: Send + Sync + Debug {
    // ---- Required ----
    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision;
    fn clone_box(&self) -> Box<dyn MultipathScheduler>;

    // ---- Optional path lifecycle ----
    fn on_path_added    (&mut self, _id: PathId) {}
    fn on_path_abandoned(&mut self, _id: PathId) {}

    // ---- Optional per-packet feedback ----
    fn on_sent(&mut self, _id: PathId, _now: Instant, _bytes: u64, _pn: u64) {}
    fn on_ack(
        &mut self,
        _id: PathId,
        _now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        _rtt: &RttEstimator,
    ) {}
    fn on_loss(&mut self, _id: PathId, _now: Instant, _lost: u64) {}
}

pub trait MultipathSchedulerFactory: Debug + Send + Sync {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler>;
}
```

### Why this shape

- **`select` takes `&dyn PathView`, not generics**, to preserve `MultipathScheduler`'s object safety. Generic methods
  break trait-object compatibility, and `Connection.packet_scheduler` / `TransportConfig.packet_scheduler` rely on
  `Box<dyn _>` / `Arc<dyn _>`. Vtable overhead per accessor is ~1–2 ns → ~30 ns total per typical `select` invocation —
  invisible against the rest of the send path.
- **`PathView` is a trait, not a concrete struct.** External scheduler authors are insulated from internal storage
  changes; tests can `impl PathView for StubView` to feed synthetic state into `select` without constructing a real
  `Connection` or `PathMap`.
- **Only two methods are required**: `select` and `clone_box` (parity with `Controller::clone_box`, used in path
  migration). Lifecycle and per-packet feedback are _opt-in_ with empty defaults. The six existing schedulers override
  none of them.
- **`AnyData { paths: &[(PathId, u64)] }`** carries per-path pending byte counts because per-path queue size is the one
  quantity the live view cannot compute and the call site is already iterating to find. The slice is `(PathId, u64)`
  pairs — not a per-path metrics DTO; only what cannot be recovered from the view.
- **`Wait(Instant)`** mirrors `Controller::pacing_delay`'s "ask again later" semantics. The initial change set treats
  `Wait` identically to `Idle` (no transmit-timer integration yet). The variant exists so callers and schedulers don't
  need to re-version the API when the wakeup wiring lands.

## 5. Concrete view — `connection/path_view.rs`

```rust
use rustc_hash::FxHashSet;
use crate::{PathId, RttEstimator};
use crate::scheduler::{PathStatus, PathView};
use super::paths::{Path, PathData, PathMap};

pub(crate) struct ConnectionPathView<'a> {
    paths: &'a PathMap<Path>,
    abandoned: &'a FxHashSet<PathId>,
}

impl<'a> ConnectionPathView<'a> {
    pub(crate) fn new(paths: &'a PathMap<Path>, abandoned: &'a FxHashSet<PathId>) -> Self {
        Self { paths, abandoned }
    }

    /// Resolves a live `&PathData`. The trait contract is that a scheduler only
    /// queries ids it observed via `iter_eligible` (under `ControlOnly`) or via
    /// the `AnyData` slice (under `AnyData`) — both of which were built from the
    /// same eligibility filter — so `active()` here must be `Some`. A panic is
    /// a contract bug.
    fn data(&self, id: PathId) -> &PathData {
        self.paths
            .get(id)
            .and_then(|p| p.data.active())
            .expect("scheduler queried unknown or non-active path")
    }
}

impl PathView for ConnectionPathView<'_> {
    fn iter_eligible(&self) -> Box<dyn Iterator<Item = PathId> + '_> {
        Box::new(self.paths.iter().filter_map(move |(id, p)| {
            let data = p.data.active()?;
            (!self.abandoned.contains(&id) && data.validated).then_some(id)
        }))
    }
    fn rtt      (&self, id: PathId) -> &RttEstimator { &self.data(id).rtt }
    fn cwnd     (&self, id: PathId) -> u64           { self.data(id).congestion.window() }
    fn in_flight(&self, id: PathId) -> u64           { self.data(id).in_flight.bytes }
    fn mtu      (&self, id: PathId) -> u16           { self.data(id).mtud.current_mtu() }
    fn status   (&self, id: PathId) -> PathStatus    { self.data(id).path_status.effective_status() }
    fn congested(&self, id: PathId) -> bool          { self.data(id).congested }
}
```

The view lives inside `connection/` because `PathData`'s fields are `pub(super)`. Schedulers never see `PathData`
directly — only the `PathView` trait.

**Visibility change required**: `PathStatusType::effective_status` in `connection/paths.rs` (currently `pub(super)`,
line 1226) becomes `pub(crate)`. No other field visibility changes.

## 6. Module layout

```text
quinn-proto/src/
├── connection/
│   ├── mod.rs                   # adds `mod path_view;`
│   ├── paths.rs                 # 1 visibility bump: effective_status → pub(crate)
│   └── path_view.rs             # NEW — ConnectionPathView, the only PathView impl
└── scheduler/
    ├── mod.rs                   # NEW — replaces the old top-level scheduler.rs
    ├── round_robin.rs
    ├── random.rs
    ├── min_rtt.rs
    ├── lower_rtt.rs
    ├── ecf.rs
    └── pats.rs
```

`quinn-proto/src/scheduler.rs` (the current top-level file) is deleted; its replacement is `scheduler/mod.rs`. The
crate's `pub mod scheduler;` line in `lib.rs` is unchanged.

## 7. Call site — `transmit/mod.rs`

Today's separate `priority_path` and `schedule_path` are replaced by a single fused `pick_path`:

```rust
fn pick_path(&mut self, now: Instant) -> Option<PathId> {
    let has_control = !self.conn.spaces[Epoch::Data]
        .pending
        .is_empty(&self.conn.streams);
    let mut candidates: SmallVec<[(PathId, u64); 8]> = SmallVec::new();

    // Pass 1: combined eligibility filter + priority bypass + per-path pending bytes.
    for (path_id, path) in self.conn.paths.iter() {
        let Some(data) = path.data.active() else { continue };
        if self.conn.abandoned_paths.contains(&path_id) || !data.validated {
            continue;
        }
        if data.challenge_pending || self.conn.spaces[Epoch::Data].pending_acks(path_id) {
            return Some(path_id);                          // priority bypass
        }
        let pending = self.conn.streams.pending_data(path_id)
                    + self.conn.datagrams.pending_data(path_id);
        if pending > 0 {
            candidates.push((path_id, pending as u64));
        }
    }
    if candidates.is_empty() && !has_control { return None; }

    // Split-borrow: scheduler is &mut while paths/abandoned are &.
    let Connection { packet_scheduler, paths, abandoned_paths, .. } = &mut *self.conn;
    let scheduler = packet_scheduler.as_mut()?;
    let view = ConnectionPathView::new(paths, abandoned_paths);

    let intent = if !candidates.is_empty() {
        TransmitIntent::AnyData { paths: &candidates }
    } else {
        TransmitIntent::ControlOnly
    };

    match scheduler.select(SelectContext { now, intent, paths: &view }) {
        SchedulerDecision::Send(p) => Some(p),
        SchedulerDecision::Wait(_) | SchedulerDecision::Idle => None,
    }
}
```

Key properties:

- **Single iteration** over `self.conn.paths` for both priority bypass and candidate collection. No per-path DTO is
  constructed.
- **`SmallVec<[(PathId, u64); 8]>`** stays on the stack for typical path counts (≤ 8). Spills to heap only beyond that.
- **`ConnectionPathView`** is a two-field struct created on the stack per call. Zero allocation.
- **"Available preferred over Backup"** is removed from the call site and moves into each scheduler (via
  `view.status(id)` plus the helper in §10).

## 8. Per-scheduler port plan

All six existing schedulers are reimplemented. None mirrors per-path state — each reads live metrics from `PathView` at
decision time. State on the struct is exactly what's intrinsic to the algorithm.

### 8.1 `round_robin.rs`

- State: `last_path_id: Option<PathId>`.
- `select`: among the candidate id set (from `AnyData.paths` or `view.iter_eligible()`), filter by `is_ready` (§10),
  then apply `prefer_available` (§10), then pick the smallest id strictly greater than `last_path_id` wrapping. Update
  `last_path_id` on success.

### 8.2 `random.rs`

- State: `StdRng`. `RandomSchedulerConfig` keeps the seed / entropy options.
- `select`: filter to ready + `prefer_available`, pick a random index.

### 8.3 `min_rtt.rs`

- State: none.
- `select`: filter to ready + `prefer_available`, pick the smallest `view.rtt(id).get()`.

### 8.4 `lower_rtt.rs`

- State: none.
- `select`: same as `min_rtt` but picks the _largest_ `view.rtt(id).get()`. Retained as a comparator in experiments.

### 8.5 `ecf.rs` — reworked to match Lim et al., CoNEXT 2017

- State: `waiting: bool`, `beta: f64`.
- `select`:
  - For `ControlOnly`: filter to ready + `prefer_available`, pick lowest `view.rtt(id).get()` (no ECF arbitration).
  - For `AnyData { paths }`:
    - Single fused pass over the slice tracks:
      - `x_f` = lowest-RTT path in `paths` (Available-preferred), regardless of cwnd headroom.
      - `x_s` = lowest-RTT _ready_ path in `paths` (Available-preferred).
      - `k_f`, `k_s` taken from the same slice entries.
    - If `x_f == x_s`: clear `waiting`, return `Send(x_s)`.
    - Else apply paper inequalities, **with per-path `k`**:
      - Inequality 1: `(1 + k_f / cwnd_f) * rtt_f < (1 + beta * waiting_int) * (rtt_s + delta)` where `waiting_int = 1`
        if `self.waiting` else `0`.
      - Inequality 2: `(k_s / cwnd_s) * rtt_s >= 2 * rtt_f + delta` where `delta = max(rtt_var_f, rtt_var_s)`.
      - If both hold: set `waiting = true`, return `Wait(now + rtt_f)`.
    - Else clear `waiting`, return `Send(x_s)`.
  - If no candidate is ready but `x_f` exists and is congested: `Wait(now + rtt_f)`.
- All metrics (`rtt_f`, `rtt_var_f`, `cwnd_f`, `mtu_f`, plus the `_s` set) are read from `view` inside the fused pass.

The critical change from today's `ecf.rs`: `k` is per-path (drawn from the `AnyData` slice) rather than reusing
`x_s.data` for both inequalities; both `x_f` and `x_s` are constrained to paths in the slice so the algorithm respects
MPQUIC stream-to-path pinning.

### 8.6 `pats.rs`

- State: none.
- `select`: among candidates, apply `prefer_available`. For each, compute `t_wait = 0` if `cwnd - in_flight >= mtu` else
  `rtt`, and `pat = t_wait + rtt/2`. Pick smallest `pat`; if that path is ready, `Send(it)`; else `Idle` (preserves
  today's "prefer to wait for predicted-fastest rather than degrade" behaviour).

## 9. `TransportConfig` integration

`config::TransportConfig::packet_scheduler: Option<Arc<dyn PacketSchedulerFactory + Send + Sync>>` becomes
`Option<Arc<dyn MultipathSchedulerFactory + Send + Sync>>`. Builder methods keep their names; only the trait type
changes. Downstream config code that constructs `RoundRobinSchedulerConfig` etc. recompiles unchanged — the factory
struct names are preserved; only the trait they implement changes.

`Connection::packet_scheduler: Option<Box<dyn PacketScheduler>>` becomes `Option<Box<dyn MultipathScheduler>>`. The
build-and-store flow at `connection/mod.rs:4077` is unchanged in shape; just renamed.

## 10. Helpers and conventions

`scheduler/mod.rs` provides two small reusable helpers so the six ports stay short:

```rust
/// True if the path has cwnd headroom for at least one MSS and isn't flagged congested.
pub(super) fn is_ready(view: &dyn PathView, id: PathId) -> bool {
    view.cwnd(id) > view.in_flight(id) + view.mtu(id) as u64 && !view.congested(id)
}

/// Filter an iterator of `(PathId, T)` by status: yield only entries where the
/// path's effective status is Available if any such entry exists; otherwise yield
/// everything. Implements today's call-site "Available preferred over Backup" rule
/// at the scheduler level.
pub(super) fn prefer_available<I, T>(
    iter: I,
    view: &dyn PathView,
) -> impl Iterator<Item = (PathId, T)>
where
    I: Iterator<Item = (PathId, T)> + Clone,
{
    let has_available = iter.clone().any(|(id, _)| matches!(view.status(id), PathStatus::Available));
    iter.filter(move |(id, _)| !has_available || matches!(view.status(*id), PathStatus::Available))
}
```

Each scheduler that wants today's status policy uses `prefer_available`; impls with a different status policy ignore it.

There is no `select_control` trait method. Each scheduler matches on `ctx.intent` inside its own `select` and handles
`ControlOnly` inline.

## 11. Testing strategy

### Unit tests with stub `PathView`

`PathView` being a trait lets tests `impl PathView for StubView { ... }` with hard-coded per-path values and call
`scheduler.select(SelectContext { ..., paths: &stub })` directly — no `Connection`, no `PathMap<Path>`. Each scheduler
ships a `#[cfg(test)] mod tests` covering its decision matrix.

For ECF specifically: hand-computed numeric cases from the paper formulas covering

- the `x_f == x_s` shortcut,
- hysteresis flip-flop (waiting → use x_s → waiting again),
- the AND-gate of inequality 1 (`lhs < rhs`) and inequality 2 (`time_on_x_s >= threshold`),
- the "no candidate ready + x_f congested" Wait branch.

### Trait-conformance helper

In `scheduler/mod.rs` under `#[cfg(test)]`: a fixture that

- builds one scheduler from any factory,
- plays a canonical timeline of `select` calls with synthetic `StubView`s,
- asserts the returned `PathId` is in `paths` slice under `AnyData` and is yielded by `iter_eligible` under
  `ControlOnly`.

Each scheduler's tests call this fixture for shared invariant coverage.

### Integration tests

In `quinn-proto/src/tests/multipath.rs` (or a sibling): one test per scheduler driving a full `Connection` with two
simulated paths, asserting forward progress. ECF additionally gets a test verifying the paper's intended "fast path
frees up → traffic moves to it" behaviour over the simulated link.

## 12. Invariants

- **Schedulers MUST only return `Send(id)` for ids they have observed in this call**:
  - under `TransmitIntent::AnyData { paths }`: `id` MUST appear in `paths`. The slice is the call site's authoritative
    statement of which paths can carry the queued bytes.
  - under `TransmitIntent::ControlOnly`: `id` MUST be in `view.iter_eligible()`.
  - Either violation is a programmer bug. The conformance helper enforces it in tests; `ConnectionPathView::data()`
    panics on unknown ids in production as a defensive check.
- **Schedulers MUST NOT retain any reference obtained from `PathView`** beyond the return of `select`. The view's
  lifetime is tied to one call; references like `&RttEstimator` would be invalidated as soon as `Connection` resumes
  mutating path state.
- **`on_path_added(id)` precedes any other event for `id`**; `on_path_abandoned(id)` is the last event for `id`.
  Schedulers that opt into lifecycle hooks should treat them as eventually-consistent observation, not as a complete
  state mirror — live state is always available via `PathView`.

## 13. Migration

A single change set:

1. Bump `effective_status` in `connection/paths.rs` from `pub(super)` to `pub(crate)`.
2. Add `connection/path_view.rs` with `ConnectionPathView`. Register `mod path_view;` in `connection/mod.rs`.
3. Delete `quinn-proto/src/scheduler.rs`. Create `scheduler/mod.rs` with the new trait surface (§4) and helpers (§10).
4. Rewrite the six existing scheduler files under `scheduler/` (or add new ones and remove old code). Each is a
   straightforward port using `&dyn PathView` accessors.
5. Change `TransportConfig::packet_scheduler` and `Connection::packet_scheduler` trait types.
6. Replace `schedule_path` and `priority_path` in `transmit/mod.rs` with the fused `pick_path` (§7).
7. Wire `on_path_added` / `on_path_abandoned` at the path open / abandon sites (one call each, side-by-side with
   existing path bookkeeping). Wire `on_sent` / `on_ack` / `on_loss` alongside the corresponding `Controller` calls. All
   five hooks have empty defaults — overriding them is opt-in.
8. Update `quinn-proto/src/tests/` references where factory names changed.

No public API additions beyond renames. No compatibility shim.

## 14. Open follow-ups (post-merge)

- Wire `SchedulerDecision::Wait(Instant)` into the transmit timer for true paced-style scheduling. The initial change
  set treats `Wait` as `Idle`.
- Add a history-aware scheduler (e.g., BLEST) once the redesign lands, as a real exercise of `on_sent` / `on_ack` /
  `on_loss`.
- Add `metrics()` to `MultipathScheduler` when qlog scheduler events arrive.
- Revisit `app_limited` in `on_ack` — currently provided to subscribers but unused by any of the six ports.

## 15. Rationale — why view-based instead of hook-mirrored

The prior spec (`2026-05-12-mpquic-scheduler-redesign-design.md`, committed `dceba0b5`) proposed a `Controller`-shaped
trait where the scheduler instance owns a `PathMap<S>` shadow of each path's metrics, updated incrementally via ~10
lifecycle hooks (`on_cwnd_updated`, `on_in_flight_updated`, `on_mtu_updated`, `on_congested`, `on_path_status_changed`,
`on_path_validated`, plus the send/ack/loss/lifecycle ones kept here). Reviewed and rejected for these reasons:

1. **The Controller analogy fits awkwardly.** `Controller` is one-per-path; its state _is_ the decision (`window()`). A
   scheduler is one-per-connection and its work is cross-path comparison; mirroring per-path metrics is duplication, not
   architecture.
2. **The mirroring bought nothing functional.** Stateful schedulers need event hooks (`on_sent`/`on_ack`/`on_loss`)
   regardless. Mirroring just shifts work in time without adding capability.
3. **Drift risk was concrete.** Every cwnd / in-flight / MTU / status mutation in `Connection` had to fire the right
   hook or the scheduler's shadow silently desyncs. Silent breakage is hard to find.
4. **Wire-up cost was real**: ~10 call sites in `Connection`, and ~6 trivial hook overrides per scheduler whose only job
   was field-mirroring.
5. **All six existing schedulers are snapshot-based.** They wanted a fresh view of live state, not an event-fed mirror.

The view-based design preserves the wins the user asked for — multi-method shape, no DTO, opt-in feedback for stateful
schedulers — while dropping the cost the mirroring approach was paying for capabilities the live view already provides.

The old spec is retained in the repo as a historical record.

## 16. Rationale — why `&dyn PathView` (trait + trait object), not a struct, not generics

The `PathView` argument to `select` has three plausible shapes in Rust. The spec picks the first; the other two are
spelled out here so the choice doesn't get re-litigated during implementation or by future readers.

### The three shapes

- **A. Trait + trait object** (current pick): `pub trait PathView { … }`, with `select` taking
  `ctx.paths: &'a dyn PathView`.
- **B. Concrete struct**: `pub struct PathView<'a> { /* private fields */ }` with inherent `impl` accessor methods.
  `select` receives `&PathView<'_>` directly.
- **C. Generic over the view**: `pub trait PathView { … }` plus
  `fn select<V: PathView>(&mut self, ctx: SelectContext<'_, V>) -> SchedulerDecision` — `PathView` as a constraint,
  monomorphized per impl.

### Why not generics (Option C)

A trait with generic methods is **not object-safe**. `MultipathScheduler` is stored as `Box<dyn MultipathScheduler>` in
`Connection.packet_scheduler` and produced by `Arc<dyn MultipathSchedulerFactory>` in `TransportConfig`. Both rely on
the trait being trait-object-compatible; adding a generic method blocks `Box<dyn _>` storage entirely.

Workarounds — sealing the generic to one concrete type, or splitting into a base object-safe trait plus a generic
extension — collapse back to one of the two non-generic shapes. Option C is therefore off the table unless scheduler
choice becomes compile-time-only, which would ripple through `TransportConfig` and break existing config ergonomics
(users picking a scheduler at runtime via the factory `Arc<dyn _>`).

### Why a trait rather than a concrete struct (B vs A)

A `pub struct PathView<'a>` with private fields and public accessors would compile fine and avoid all dynamic dispatch.
Three things are lost:

- **Decoupling from internal storage.** `PathView` is part of the public surface — external scheduler authors implement
  `MultipathScheduler` and receive `&dyn PathView`. With a concrete struct, every accessor signature, every internal
  storage decision (does `cwnd()` call `Controller::window()` directly, or read a cache? does `mtu()` go through
  `mtud.current_mtu()` or a per-path field?) becomes a source-level commitment to downstream impls. With a trait, the
  impl can mutate freely under the same interface.
- **Test mockability.** Unit tests want to feed synthetic per-path state into `select` and assert the decision. With a
  trait, the test does `impl PathView for StubView { fn rtt(&self, id) -> &RttEstimator { … } /* … */ }` and passes
  `&stub` to `select` — no fixtures. With a concrete struct, the test must either build a real `PathMap<Path>` populated
  with real `PathData` (heavy fixture, large surface, brittle to internal changes) or invent a back-door — typically an
  internal enum or another trait — that reinvents the trait shape with worse ergonomics.
- **Composability and future impls.** Today there is exactly one impl, `ConnectionPathView`. Future possibilities — a
  recorded/replayed view for offline debugging, a tracing decorator that logs each accessor before forwarding to an
  inner view, a view that surfaces additional metrics for qlog — are trivial trait impls under A and either impossible
  or require the internal-enum back-door under B.

### What `&dyn PathView` adds

- **Type erasure**: schedulers don't see `PathData`, `PathMap<Path>`, or any internal type. They depend only on the
  trait.
- **Object-safety preservation**: `MultipathScheduler` itself can remain `Box<dyn _>`-storable.
- **Stable surface**: the trait is the contract. Internal refactors of `Connection`'s path storage don't ripple to
  downstream impls.
- **Cheap composition**: a wrapper that forwards to an inner `&dyn PathView` (a tracing shim, a filtering shim that
  hides certain ids, etc.) is a few lines of mechanical impl.

### What `&dyn PathView` costs

- **Vtable indirection** — one indirect call per accessor invocation. ~1–2 ns each on modern CPUs with predicted
  branches.
- **Loss of inlining** — `view.cwnd(id)` is opaque to the compiler; the body cannot be folded into surrounding
  arithmetic. The accessor bodies are themselves trivial here (a field read, or one indirect call into
  `Controller::window()` which is _already_ `dyn`-dispatched everywhere else in the crate), so there is little to inline
  anyway.
- **Fat pointer** — `&dyn PathView` is two words (data + vtable) instead of one. 8 extra bytes on the stack per `select`
  call.
- **`iter_eligible` returns `Box<dyn Iterator<Item = PathId> + '_>`** — one tiny heap allocation per call. ECF and the
  other data-path schedulers iterate the `AnyData` slice directly and never call `iter_eligible`; only the `ControlOnly`
  fallback inside each scheduler triggers the boxed iterator. So this cost shows up at most once per control-only
  `select`, not on the data hot path.

### Concrete total at the call site

ECF (the heaviest scheduler) reads ~5 view accessors per candidate path × ~4 typical paths ≈ 20 indirect calls per
`select`. At ~1–2 ns each, that is 20–40 ns of vtable overhead per scheduling decision. Schedulers decide roughly once
per packet sent — hundreds per second per connection in normal use — for under 10 µs/sec/connection of vtable overhead
total. Invisible against everything else in the send path: the actual algorithm work, the framing, the crypto.

### Summary

Option A trades a bounded, real-but-trivial runtime cost (≈30 ns/select) for substantial structural wins (decoupling,
test ergonomics, stable public contract, composable impls). Option B is the right call only if external scheduler
authors don't exist and tests don't need to mock — neither of which holds here. Option C would force a different storage
shape that the rest of the crate (TransportConfig, Connection) already rejects via its `Box<dyn _>` patterns. A wins.
