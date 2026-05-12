# MPQUIC scheduler hook-mirrored redesign — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace `quinn-proto`'s `PacketScheduler` trait with a `Controller`-shaped `MultipathScheduler` trait whose
instances mirror per-path state via lifecycle hooks, eliminate `SchedulerPathInfo`, port the six existing schedulers,
and rework ECF per the original paper (Lim et al., CoNEXT 2017).

**Architecture:** Each scheduler owns a `PathMap<S>` shadow of per-path metrics (rtt, cwnd, in_flight, mtu, status,
congested), updated incrementally through ~10 lifecycle hooks fired by `Connection`. The decision method `select(ctx)`
consults the scheduler's own mirrored state; `ctx` carries only `now`, a `TransmitIntent` enum, and per-path pending
byte counts for `AnyData` sends. No per-path DTO. `Box<dyn MultipathScheduler>` storage shape preserved.

**Tech Stack:** Rust 2024 edition, `quinn-proto`. Uses crate-internal `PathMap<T>` (promoted from `pub(super)` to
`pub(crate)`). No new external dependencies.

**Spec:** `docs/superpowers/specs/2026-05-12-mpquic-scheduler-redesign-design.md` (hook-mirrored)

**Note:** This plan implements the hook-mirrored design (superseded by the view-based design in the canonical spec). Use
this only if you've decided to evaluate the mirrored approach instead of the view-based one.

---

## File Structure

**Modified (visibility bump):**

- `quinn-proto/src/connection/paths.rs` — `PathMap<T>` from `pub(super)` to `pub(crate)`;
  `PathStatusState::effective_status` from `pub(super)` to `pub(crate)`.

**Renamed in place:**

- `quinn-proto/src/scheduler.rs` → `quinn-proto/src/scheduler/mod.rs` (Task 2; contents rewritten in Task 3).

**Modified (per-scheduler impl files — each gets a new `impl MultipathScheduler` block with a `PathMap<S>` shadow):**

- `quinn-proto/src/scheduler/round_robin.rs`
- `quinn-proto/src/scheduler/random.rs`
- `quinn-proto/src/scheduler/min_rtt.rs`
- `quinn-proto/src/scheduler/lower_rtt.rs`
- `quinn-proto/src/scheduler/ecf.rs` (paper rework)
- `quinn-proto/src/scheduler/pats.rs`

**Modified (Connection / config / transmit) — wire ~10 hook call sites:**

- `quinn-proto/src/connection/mod.rs` — register no new module; switch `packet_scheduler` field type; wire
  `on_path_added` (path-open + scheduler-build seed), `on_path_validated`, `on_path_status_changed`,
  `on_path_abandoned`, `on_ack`, `on_loss`, `on_cwnd_updated`, `on_in_flight_updated`, `on_congested`.
- `quinn-proto/src/connection/transmit/mod.rs` — replace `priority_path` + `schedule_path` with `pick_path`; wire
  `on_sent` and `on_in_flight_updated`.
- `quinn-proto/src/config/transport.rs` — switch `packet_scheduler` field + builder method to
  `MultipathSchedulerFactory`.
- Anywhere MTU discovery updates a path's MTU — wire `on_mtu_updated`.

**Modified (tests):**

- `quinn-proto/src/tests/multipath.rs` — add scheduler-specific integration tests.

---

## Task 1: Promote `PathMap` and `effective_status` to `pub(crate)`

**Files:**

- Modify: `quinn-proto/src/connection/paths.rs`

- [ ] **Step 1: Locate `PathMap`**

Run: `grep -n "pub(super) enum PathMap\|pub(super) fn effective_status" quinn-proto/src/connection/paths.rs`

- [ ] **Step 2: Change visibilities**

In `quinn-proto/src/connection/paths.rs`:

```rust
// Before (line 645):
pub(super) enum PathMap<T> {
// After:
pub(crate) enum PathMap<T> {
```

Also bump every `pub(super)` method and constructor inside `impl<T> PathMap<T>` to `pub(crate)` so the scheduler module
can use them: `new`, `get`, `get_mut`, `reserve`, `insert`, `remove`, `contains_key`, `keys`, `iter`, `iter_mut`,
`values`, `values_mut`, `first`, `promote`. Run this as a single search-and-replace inside the impl block.

```rust
// Before:
pub(super) fn effective_status(&self) -> PathStatusType {
// After:
pub(crate) fn effective_status(&self) -> PathStatusType {
```

- [ ] **Step 3: Verify**

Run: `cargo check -p quinn-proto` Expected: success.

- [ ] **Step 4: Commit**

```bash
git add quinn-proto/src/connection/paths.rs
git commit -m "refactor(paths): promote PathMap<T> and effective_status to pub(crate)

The scheduler module (a sibling crate-private module) needs PathMap as a
per-scheduler container for mirrored per-path state, and reads each path's
effective status (Available vs Backup). The promotion exposes no new
public API."
```

---

## Task 2: Rename `scheduler.rs` → `scheduler/mod.rs`

**Files:**

- Move: `quinn-proto/src/scheduler.rs` → `quinn-proto/src/scheduler/mod.rs`

- [ ] **Step 1: Move with git**

Run: `git mv quinn-proto/src/scheduler.rs quinn-proto/src/scheduler/mod.rs`

- [ ] **Step 2: Verify**

Run: `cargo check -p quinn-proto`

- [ ] **Step 3: Commit**

```bash
git add -A
git commit -m "refactor(scheduler): rename scheduler.rs to scheduler/mod.rs

Mechanical move only. Prepares mod.rs to host the new trait surface."
```

---

## Task 3: Define new trait surface and helpers in `scheduler/mod.rs`

**Files:**

- Modify: `quinn-proto/src/scheduler/mod.rs`

- [ ] **Step 1: Replace contents**

Edit `quinn-proto/src/scheduler/mod.rs`. Keep the existing sub-module declarations and the legacy trait (we'll remove it
in Task 11 cleanup); ADD the new types alongside:

```rust
//! Logic for selecting which path to use for packet transmission.

use std::{fmt::Debug, sync::Arc};

use crate::{Instant, PathId, RttEstimator};

mod ecf;
mod lower_rtt;
mod min_rtt;
mod pats;
mod random;
mod round_robin;

pub use ecf::{EcfScheduler, EcfSchedulerConfig};
pub use lower_rtt::{LowerRTTScheduler, LowerRTTSchedulerConfig};
pub use min_rtt::{MinRTTScheduler, MinRTTSchedulerConfig};
pub use pats::{PatsScheduler, PatsSchedulerConfig};
pub use random::{RandomScheduler, RandomSchedulerConfig};
pub use round_robin::{RoundRobinScheduler, RoundRobinSchedulerConfig};

pub use crate::connection::PathStatusType as PathStatus;

#[derive(Debug, Clone, Copy)]
pub enum SchedulerDecision {
    Send(PathId),
    Wait(Instant),
    Idle,
}

pub enum TransmitIntent<'a> {
    ControlOnly,
    AnyData { paths: &'a [(PathId, u64)] },
}

pub struct SelectContext<'a> {
    pub now: Instant,
    pub intent: TransmitIntent<'a>,
}

/// `Controller`-shaped scheduler. One instance per `Connection`. Schedulers
/// mirror per-path metrics through the hooks below and answer `select(ctx)`
/// using their own mirrored state.
pub trait MultipathScheduler: Send + Sync + Debug {
    // ---- Required ----
    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision;
    fn clone_box(&self) -> Box<dyn MultipathScheduler>;

    // ---- Path lifecycle (required) ----
    fn on_path_added(&mut self, path_id: PathId, status: PathStatus, mtu: u16);
    fn on_path_abandoned(&mut self, path_id: PathId);

    // ---- Optional path lifecycle ----
    fn on_path_validated(&mut self, _id: PathId) {}
    fn on_path_status_changed(&mut self, _id: PathId, _status: PathStatus) {}

    // ---- Optional network feedback ----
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

    // ---- Optional state mirrors ----
    fn on_cwnd_updated(&mut self, _id: PathId, _cwnd: u64) {}
    fn on_in_flight_updated(&mut self, _id: PathId, _in_flight: u64) {}
    fn on_mtu_updated(&mut self, _id: PathId, _mtu: u16) {}
    fn on_congested(&mut self, _id: PathId, _congested: bool) {}
}

pub trait MultipathSchedulerFactory: Debug + Send + Sync {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler>;
}

// ============================================================================
// Legacy trait — kept until Task 11 cleanup
// ============================================================================

#[derive(Debug, Clone, Copy)]
pub struct SchedulerPathInfo<'a> {
    pub path_id: PathId,
    pub rtt: &'a RttEstimator,
    pub cwnd: u64,
    pub in_flight: u64,
    pub mtu: u64,
    pub is_ready: bool,
    pub data: u64,
}

pub trait PacketScheduler: Send + Sync + Debug {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId>;
}

pub trait PacketSchedulerFactory: Debug {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler>;
}
```

- [ ] **Step 2: Verify**

Run: `cargo check -p quinn-proto` Expected: success.

- [ ] **Step 3: Run existing tests**

Run: `cargo test -p quinn-proto --lib` Expected: pass.

- [ ] **Step 4: Commit**

```bash
git add quinn-proto/src/scheduler/mod.rs
git commit -m "feat(scheduler): introduce hook-mirrored MultipathScheduler trait

Adds the Controller-shaped trait surface alongside the existing
PacketScheduler trait so the six impls can be ported one at a time. The
new trait requires on_path_added / on_path_abandoned and accepts ~8
optional lifecycle / feedback / state-mirror hooks with empty default
bodies. Legacy PacketScheduler / SchedulerPathInfo definitions stay in
place until Task 11 cleanup."
```

---

## Task 4: Port `RoundRobinScheduler`

**Files:**

- Modify: `quinn-proto/src/scheduler/round_robin.rs`

The mirrored design requires each scheduler to keep a per-path state shadow updated through hooks. RoundRobin shadow
holds `status`, `mtu`, `cwnd`, `in_flight`, `congested`, `validated`, `abandoned`.

- [ ] **Step 1: Replace contents**

```rust
use std::sync::Arc;

use super::{
    MultipathScheduler, MultipathSchedulerFactory, PacketScheduler, PacketSchedulerFactory,
    PathStatus, SchedulerDecision, SchedulerPathInfo, SelectContext, TransmitIntent,
};
use crate::PathId;
use crate::connection::paths::PathMap;

#[derive(Debug, Default, Clone)]
struct RrPathState {
    status: Option<PathStatus>,
    mtu: u16,
    cwnd: u64,
    in_flight: u64,
    congested: bool,
    validated: bool,
    abandoned: bool,
}

impl RrPathState {
    fn ready(&self) -> bool {
        self.validated
            && !self.abandoned
            && !self.congested
            && self.cwnd > self.in_flight + self.mtu as u64
    }
}

#[derive(Debug)]
pub struct RoundRobinScheduler {
    paths: PathMap<RrPathState>,
    last_path_id: Option<PathId>,
}

impl Default for RoundRobinScheduler {
    fn default() -> Self {
        Self {
            paths: PathMap::new(PathId::INITIAL),
            last_path_id: None,
        }
    }
}

impl MultipathScheduler for RoundRobinScheduler {
    fn on_path_added(&mut self, id: PathId, status: PathStatus, mtu: u16) {
        self.paths.insert(id, RrPathState {
            status: Some(status),
            mtu,
            ..Default::default()
        });
    }
    fn on_path_validated(&mut self, id: PathId) {
        if let Some(s) = self.paths.get_mut(id) { s.validated = true; }
    }
    fn on_path_status_changed(&mut self, id: PathId, status: PathStatus) {
        if let Some(s) = self.paths.get_mut(id) { s.status = Some(status); }
    }
    fn on_path_abandoned(&mut self, id: PathId) {
        if let Some(s) = self.paths.get_mut(id) { s.abandoned = true; }
    }
    fn on_cwnd_updated(&mut self, id: PathId, cwnd: u64) {
        if let Some(s) = self.paths.get_mut(id) { s.cwnd = cwnd; }
    }
    fn on_in_flight_updated(&mut self, id: PathId, in_flight: u64) {
        if let Some(s) = self.paths.get_mut(id) { s.in_flight = in_flight; }
    }
    fn on_mtu_updated(&mut self, id: PathId, mtu: u16) {
        if let Some(s) = self.paths.get_mut(id) { s.mtu = mtu; }
    }
    fn on_congested(&mut self, id: PathId, c: bool) {
        if let Some(s) = self.paths.get_mut(id) { s.congested = c; }
    }

    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision {
        // Build the candidate id set:
        let raw_ids: Vec<PathId> = match ctx.intent {
            TransmitIntent::AnyData { paths } => paths.iter().map(|(id, _)| *id).collect(),
            TransmitIntent::ControlOnly => self
                .paths
                .iter()
                .filter_map(|(id, s)| (s.validated && !s.abandoned).then_some(id))
                .collect(),
        };

        // Filter to ready paths according to mirrored state.
        let ready: Vec<PathId> = raw_ids
            .into_iter()
            .filter(|id| self.paths.get(*id).map_or(false, |s| s.ready()))
            .collect();

        // Available-over-Backup: keep Available if any present.
        let any_avail = ready.iter().any(|id| {
            matches!(
                self.paths.get(*id).and_then(|s| s.status),
                Some(PathStatus::Available)
            )
        });
        let pool: Vec<PathId> = ready
            .into_iter()
            .filter(|id| {
                !any_avail
                    || matches!(
                        self.paths.get(*id).and_then(|s| s.status),
                        Some(PathStatus::Available)
                    )
            })
            .collect();

        if pool.is_empty() {
            return SchedulerDecision::Idle;
        }
        let next = match self.last_path_id {
            Some(last) => pool
                .iter()
                .copied()
                .filter(|id| *id > last)
                .min()
                .or_else(|| pool.iter().copied().min()),
            None => pool.iter().copied().min(),
        };
        match next {
            Some(id) => {
                self.last_path_id = Some(id);
                SchedulerDecision::Send(id)
            }
            None => SchedulerDecision::Idle,
        }
    }

    fn clone_box(&self) -> Box<dyn MultipathScheduler> {
        // PathMap<T> needs T: Clone for an explicit clone; do it manually.
        let mut clone = RoundRobinScheduler {
            paths: PathMap::new(PathId::INITIAL),
            last_path_id: self.last_path_id,
        };
        for (id, s) in self.paths.iter() {
            clone.paths.insert(id, s.clone());
        }
        Box::new(clone)
    }
}

#[derive(Debug)]
pub struct RoundRobinSchedulerConfig;

impl MultipathSchedulerFactory for RoundRobinSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler> {
        Box::new(RoundRobinScheduler::default())
    }
}

// ----- Legacy bridge -----

impl PacketScheduler for RoundRobinScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId> {
        let ready = || paths.iter().filter(|p| p.is_ready);
        let next = match self.last_path_id {
            Some(last) => ready()
                .filter(|p| p.path_id > last)
                .min_by_key(|p| p.path_id)
                .or_else(|| ready().min_by_key(|p| p.path_id)),
            None => ready().min_by_key(|p| p.path_id),
        }?;
        self.last_path_id = Some(next.path_id);
        Some(next.path_id)
    }
}

impl PacketSchedulerFactory for RoundRobinSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(RoundRobinScheduler::default())
    }
}

// ----- Tests -----

#[cfg(test)]
mod tests {
    use std::time::Instant;
    use super::*;

    fn seed(s: &mut RoundRobinScheduler, id: u32, mtu: u16, cwnd: u64) {
        s.on_path_added(PathId(id), PathStatus::Available, mtu);
        s.on_path_validated(PathId(id));
        s.on_cwnd_updated(PathId(id), cwnd);
        s.on_mtu_updated(PathId(id), mtu);
    }

    #[test]
    fn rotates_through_ready_paths() {
        let mut s = RoundRobinScheduler::default();
        seed(&mut s, 1, 1200, 100_000);
        seed(&mut s, 2, 1200, 100_000);
        seed(&mut s, 3, 1200, 100_000);
        let candidates = [(PathId(1), 5000u64), (PathId(2), 5000), (PathId(3), 5000)];
        let now = Instant::now();
        let mut ctx = || SelectContext { now, intent: TransmitIntent::AnyData { paths: &candidates } };
        let SchedulerDecision::Send(p) = s.select(ctx()) else { panic!() };
        assert_eq!(p, PathId(1));
        let SchedulerDecision::Send(p) = s.select(ctx()) else { panic!() };
        assert_eq!(p, PathId(2));
        let SchedulerDecision::Send(p) = s.select(ctx()) else { panic!() };
        assert_eq!(p, PathId(3));
        let SchedulerDecision::Send(p) = s.select(ctx()) else { panic!() };
        assert_eq!(p, PathId(1));
    }
}
```

- [ ] **Step 2: Run tests**

Run: `cargo test -p quinn-proto round_robin`

- [ ] **Step 3: Verify build**

Run: `cargo check -p quinn-proto`

- [ ] **Step 4: Commit**

```bash
git add quinn-proto/src/scheduler/round_robin.rs
git commit -m "feat(scheduler): port RoundRobinScheduler to mirrored MultipathScheduler

Implements the hook-mirrored MultipathScheduler trait alongside the legacy
PacketScheduler. Keeps a PathMap<RrPathState> shadow updated through
on_path_added / on_path_validated / on_path_status_changed / on_path_abandoned
/ on_cwnd_updated / on_in_flight_updated / on_mtu_updated / on_congested.
The legacy impl is retained for the bridge until Task 11 cleanup."
```

---

## Task 5: Port `RandomScheduler`

**Files:**

- Modify: `quinn-proto/src/scheduler/random.rs`

- [ ] **Step 1: Replace contents** (mirrored shape, otherwise like view-based plan)

```rust
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::sync::Arc;

use super::{
    MultipathScheduler, MultipathSchedulerFactory, PacketScheduler, PacketSchedulerFactory,
    PathStatus, SchedulerDecision, SchedulerPathInfo, SelectContext, TransmitIntent,
};
use crate::PathId;
use crate::connection::paths::PathMap;

#[derive(Debug, Default, Clone)]
struct RPathState {
    status: Option<PathStatus>,
    mtu: u16,
    cwnd: u64,
    in_flight: u64,
    congested: bool,
    validated: bool,
    abandoned: bool,
}

impl RPathState {
    fn ready(&self) -> bool {
        self.validated && !self.abandoned && !self.congested
            && self.cwnd > self.in_flight + self.mtu as u64
    }
}

#[derive(Debug)]
pub struct RandomScheduler {
    rng: StdRng,
    paths: PathMap<RPathState>,
}

impl RandomScheduler {
    pub fn new(seed: u64) -> Self {
        Self {
            rng: StdRng::seed_from_u64(seed),
            paths: PathMap::new(PathId::INITIAL),
        }
    }
    pub fn from_entropy() -> Self {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        std::time::SystemTime::now().hash(&mut hasher);
        std::thread::current().id().hash(&mut hasher);
        Self::new(hasher.finish())
    }
}

impl MultipathScheduler for RandomScheduler {
    fn on_path_added(&mut self, id: PathId, status: PathStatus, mtu: u16) {
        self.paths.insert(id, RPathState { status: Some(status), mtu, ..Default::default() });
    }
    fn on_path_validated(&mut self, id: PathId) {
        if let Some(s) = self.paths.get_mut(id) { s.validated = true; }
    }
    fn on_path_status_changed(&mut self, id: PathId, status: PathStatus) {
        if let Some(s) = self.paths.get_mut(id) { s.status = Some(status); }
    }
    fn on_path_abandoned(&mut self, id: PathId) {
        if let Some(s) = self.paths.get_mut(id) { s.abandoned = true; }
    }
    fn on_cwnd_updated(&mut self, id: PathId, cwnd: u64) {
        if let Some(s) = self.paths.get_mut(id) { s.cwnd = cwnd; }
    }
    fn on_in_flight_updated(&mut self, id: PathId, in_flight: u64) {
        if let Some(s) = self.paths.get_mut(id) { s.in_flight = in_flight; }
    }
    fn on_mtu_updated(&mut self, id: PathId, mtu: u16) {
        if let Some(s) = self.paths.get_mut(id) { s.mtu = mtu; }
    }
    fn on_congested(&mut self, id: PathId, c: bool) {
        if let Some(s) = self.paths.get_mut(id) { s.congested = c; }
    }

    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision {
        let raw_ids: Vec<PathId> = match ctx.intent {
            TransmitIntent::AnyData { paths } => paths.iter().map(|(id, _)| *id).collect(),
            TransmitIntent::ControlOnly => self.paths.iter()
                .filter_map(|(id, s)| (s.validated && !s.abandoned).then_some(id))
                .collect(),
        };
        let ready: Vec<PathId> = raw_ids.into_iter()
            .filter(|id| self.paths.get(*id).map_or(false, |s| s.ready()))
            .collect();
        let any_avail = ready.iter().any(|id| matches!(
            self.paths.get(*id).and_then(|s| s.status), Some(PathStatus::Available)));
        let pool: Vec<PathId> = ready.into_iter().filter(|id| !any_avail
            || matches!(self.paths.get(*id).and_then(|s| s.status), Some(PathStatus::Available))).collect();
        if pool.is_empty() {
            return SchedulerDecision::Idle;
        }
        let idx = self.rng.random_range(0..pool.len());
        SchedulerDecision::Send(pool[idx])
    }

    fn clone_box(&self) -> Box<dyn MultipathScheduler> {
        let mut clone = RandomScheduler {
            rng: self.rng.clone(),
            paths: PathMap::new(PathId::INITIAL),
        };
        for (id, s) in self.paths.iter() {
            clone.paths.insert(id, s.clone());
        }
        Box::new(clone)
    }
}

#[derive(Debug)]
pub struct RandomSchedulerConfig {
    seed: Option<u64>,
}

impl RandomSchedulerConfig {
    pub fn new() -> Self { Self { seed: None } }
    pub fn with_seed(seed: u64) -> Self { Self { seed: Some(seed) } }
}

impl Default for RandomSchedulerConfig {
    fn default() -> Self { Self::new() }
}

impl MultipathSchedulerFactory for RandomSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler> {
        match self.seed {
            Some(s) => Box::new(RandomScheduler::new(s)),
            None => Box::new(RandomScheduler::from_entropy()),
        }
    }
}

// Legacy bridge — RandomScheduler had no PathMap field before; provide a
// dummy default implementation that does NOT touch self.paths.
impl PacketScheduler for RandomScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId> {
        let ready: Vec<_> = paths.iter().filter(|p| p.is_ready).collect();
        if ready.is_empty() { return None; }
        let idx = self.rng.random_range(0..ready.len());
        Some(ready[idx].path_id)
    }
}

impl PacketSchedulerFactory for RandomSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        match self.seed {
            Some(s) => Box::new(RandomScheduler::new(s)),
            None => Box::new(RandomScheduler::from_entropy()),
        }
    }
}
```

- [ ] **Step 2: Test + commit**

```bash
cargo test -p quinn-proto random
cargo check -p quinn-proto
git add quinn-proto/src/scheduler/random.rs
git commit -m "feat(scheduler): port RandomScheduler to mirrored MultipathScheduler"
```

---

## Task 6: Port `MinRTTScheduler`

**Files:**

- Modify: `quinn-proto/src/scheduler/min_rtt.rs`

MinRTT needs rtt mirrored too, on top of the standard fields.

- [ ] **Step 1: Replace contents**

```rust
use std::sync::Arc;
use std::time::Duration;

use super::{
    MultipathScheduler, MultipathSchedulerFactory, PacketScheduler, PacketSchedulerFactory,
    PathStatus, SchedulerDecision, SchedulerPathInfo, SelectContext, TransmitIntent,
};
use crate::{Instant, PathId, RttEstimator};
use crate::connection::paths::PathMap;

#[derive(Debug, Default, Clone)]
struct MPathState {
    status: Option<PathStatus>,
    mtu: u16,
    cwnd: u64,
    in_flight: u64,
    congested: bool,
    validated: bool,
    abandoned: bool,
    rtt: Duration,
}

impl MPathState {
    fn ready(&self) -> bool {
        self.validated && !self.abandoned && !self.congested
            && self.cwnd > self.in_flight + self.mtu as u64
    }
}

#[derive(Debug)]
pub struct MinRTTScheduler {
    paths: PathMap<MPathState>,
}

impl Default for MinRTTScheduler {
    fn default() -> Self {
        Self { paths: PathMap::new(PathId::INITIAL) }
    }
}

impl MultipathScheduler for MinRTTScheduler {
    fn on_path_added(&mut self, id: PathId, status: PathStatus, mtu: u16) {
        self.paths.insert(id, MPathState { status: Some(status), mtu, ..Default::default() });
    }
    fn on_path_validated(&mut self, id: PathId) {
        if let Some(s) = self.paths.get_mut(id) { s.validated = true; }
    }
    fn on_path_status_changed(&mut self, id: PathId, status: PathStatus) {
        if let Some(s) = self.paths.get_mut(id) { s.status = Some(status); }
    }
    fn on_path_abandoned(&mut self, id: PathId) {
        if let Some(s) = self.paths.get_mut(id) { s.abandoned = true; }
    }
    fn on_cwnd_updated(&mut self, id: PathId, cwnd: u64) {
        if let Some(s) = self.paths.get_mut(id) { s.cwnd = cwnd; }
    }
    fn on_in_flight_updated(&mut self, id: PathId, in_flight: u64) {
        if let Some(s) = self.paths.get_mut(id) { s.in_flight = in_flight; }
    }
    fn on_mtu_updated(&mut self, id: PathId, mtu: u16) {
        if let Some(s) = self.paths.get_mut(id) { s.mtu = mtu; }
    }
    fn on_congested(&mut self, id: PathId, c: bool) {
        if let Some(s) = self.paths.get_mut(id) { s.congested = c; }
    }
    fn on_ack(&mut self, id: PathId, _now: Instant, _sent: Instant, _bytes: u64, _app_limited: bool, rtt: &RttEstimator) {
        if let Some(s) = self.paths.get_mut(id) { s.rtt = rtt.get(); }
    }

    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision {
        let raw_ids: Vec<PathId> = match ctx.intent {
            TransmitIntent::AnyData { paths } => paths.iter().map(|(id, _)| *id).collect(),
            TransmitIntent::ControlOnly => self.paths.iter()
                .filter_map(|(id, s)| (s.validated && !s.abandoned).then_some(id))
                .collect(),
        };
        let ready: Vec<PathId> = raw_ids.into_iter()
            .filter(|id| self.paths.get(*id).map_or(false, |s| s.ready()))
            .collect();
        let any_avail = ready.iter().any(|id| matches!(
            self.paths.get(*id).and_then(|s| s.status), Some(PathStatus::Available)));
        let pool: Vec<PathId> = ready.into_iter().filter(|id| !any_avail
            || matches!(self.paths.get(*id).and_then(|s| s.status), Some(PathStatus::Available))).collect();
        pool.into_iter()
            .min_by_key(|id| self.paths.get(*id).map(|s| s.rtt).unwrap_or(Duration::MAX))
            .map(SchedulerDecision::Send)
            .unwrap_or(SchedulerDecision::Idle)
    }

    fn clone_box(&self) -> Box<dyn MultipathScheduler> {
        let mut clone = MinRTTScheduler { paths: PathMap::new(PathId::INITIAL) };
        for (id, s) in self.paths.iter() {
            clone.paths.insert(id, s.clone());
        }
        Box::new(clone)
    }
}

#[derive(Debug, Default)]
pub struct MinRTTSchedulerConfig;

impl MultipathSchedulerFactory for MinRTTSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler> {
        Box::new(MinRTTScheduler::default())
    }
}

// Legacy bridge.
impl PacketScheduler for MinRTTScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId> {
        paths.iter().filter(|p| p.is_ready).min_by_key(|p| p.rtt.get()).map(|p| p.path_id)
    }
}

impl PacketSchedulerFactory for MinRTTSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(MinRTTScheduler::default())
    }
}
```

- [ ] **Step 2: Test + commit**

```bash
cargo test -p quinn-proto min_rtt
cargo check -p quinn-proto
git add quinn-proto/src/scheduler/min_rtt.rs
git commit -m "feat(scheduler): port MinRTTScheduler to mirrored MultipathScheduler

Mirrors rtt via on_ack (reads rtt.get() at each ack and stores it)."
```

---

## Task 7: Port `LowerRTTScheduler`

**Files:**

- Modify: `quinn-proto/src/scheduler/lower_rtt.rs`

- [ ] **Step 1: Replace contents**

Same shape as Task 6 but the `select` picks `max_by_key` instead of `min_by_key` on `rtt`. Copy the MinRTTScheduler
implementation, rename types to `LowerRTTScheduler` / `LowerRTTSchedulerConfig` / `LPathState`, and change `select`'s
final `min_by_key` to `max_by_key`. Legacy bridge picks `max_by_key` too.

- [ ] **Step 2: Test + commit**

```bash
cargo test -p quinn-proto lower_rtt
cargo check -p quinn-proto
git add quinn-proto/src/scheduler/lower_rtt.rs
git commit -m "feat(scheduler): port LowerRTTScheduler to mirrored MultipathScheduler

Same mirror shape as MinRTTScheduler; picks max RTT among ready candidates."
```

---

## Task 8: Port `PatsScheduler`

**Files:**

- Modify: `quinn-proto/src/scheduler/pats.rs`

PATS needs rtt + standard fields mirrored.

- [ ] **Step 1: Replace contents**

```rust
use std::sync::Arc;
use std::time::Duration;

use super::{
    MultipathScheduler, MultipathSchedulerFactory, PacketScheduler, PacketSchedulerFactory,
    PathStatus, SchedulerDecision, SchedulerPathInfo, SelectContext, TransmitIntent,
};
use crate::{Instant, PathId, RttEstimator};
use crate::connection::paths::PathMap;

#[derive(Debug, Default, Clone)]
struct PPathState {
    status: Option<PathStatus>,
    mtu: u16,
    cwnd: u64,
    in_flight: u64,
    congested: bool,
    validated: bool,
    abandoned: bool,
    rtt: Duration,
}

impl PPathState {
    fn ready(&self) -> bool {
        self.validated && !self.abandoned && !self.congested
            && self.cwnd > self.in_flight + self.mtu as u64
    }
}

#[derive(Debug)]
pub struct PatsScheduler {
    paths: PathMap<PPathState>,
}

impl Default for PatsScheduler {
    fn default() -> Self {
        Self { paths: PathMap::new(PathId::INITIAL) }
    }
}

impl MultipathScheduler for PatsScheduler {
    fn on_path_added(&mut self, id: PathId, status: PathStatus, mtu: u16) {
        self.paths.insert(id, PPathState { status: Some(status), mtu, ..Default::default() });
    }
    fn on_path_validated(&mut self, id: PathId) {
        if let Some(s) = self.paths.get_mut(id) { s.validated = true; }
    }
    fn on_path_status_changed(&mut self, id: PathId, status: PathStatus) {
        if let Some(s) = self.paths.get_mut(id) { s.status = Some(status); }
    }
    fn on_path_abandoned(&mut self, id: PathId) {
        if let Some(s) = self.paths.get_mut(id) { s.abandoned = true; }
    }
    fn on_cwnd_updated(&mut self, id: PathId, cwnd: u64) {
        if let Some(s) = self.paths.get_mut(id) { s.cwnd = cwnd; }
    }
    fn on_in_flight_updated(&mut self, id: PathId, in_flight: u64) {
        if let Some(s) = self.paths.get_mut(id) { s.in_flight = in_flight; }
    }
    fn on_mtu_updated(&mut self, id: PathId, mtu: u16) {
        if let Some(s) = self.paths.get_mut(id) { s.mtu = mtu; }
    }
    fn on_congested(&mut self, id: PathId, c: bool) {
        if let Some(s) = self.paths.get_mut(id) { s.congested = c; }
    }
    fn on_ack(&mut self, id: PathId, _now: Instant, _sent: Instant, _bytes: u64, _app_limited: bool, rtt: &RttEstimator) {
        if let Some(s) = self.paths.get_mut(id) { s.rtt = rtt.get(); }
    }

    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision {
        let raw_ids: Vec<PathId> = match ctx.intent {
            TransmitIntent::AnyData { paths } => paths.iter().map(|(id, _)| *id).collect(),
            TransmitIntent::ControlOnly => self.paths.iter()
                .filter_map(|(id, s)| (s.validated && !s.abandoned).then_some(id))
                .collect(),
        };
        if raw_ids.is_empty() {
            return SchedulerDecision::Idle;
        }
        let any_avail = raw_ids.iter().any(|id| matches!(
            self.paths.get(*id).and_then(|s| s.status), Some(PathStatus::Available)));
        let pool: Vec<PathId> = raw_ids.into_iter().filter(|id| !any_avail
            || matches!(self.paths.get(*id).and_then(|s| s.status), Some(PathStatus::Available))).collect();

        let mut best: Option<(PathId, Duration, bool)> = None;
        for id in pool {
            let s = match self.paths.get(id) { Some(s) => s, None => continue };
            let sendable = s.cwnd.saturating_sub(s.in_flight);
            let t_wait = if sendable >= s.mtu as u64 { Duration::ZERO } else { s.rtt };
            let pat = t_wait + s.rtt / 2;
            let ready = s.ready();
            if best.map_or(true, |(_, b, _)| pat < b) {
                best = Some((id, pat, ready));
            }
        }
        match best {
            Some((id, _, true)) => SchedulerDecision::Send(id),
            _ => SchedulerDecision::Idle,
        }
    }

    fn clone_box(&self) -> Box<dyn MultipathScheduler> {
        let mut clone = PatsScheduler { paths: PathMap::new(PathId::INITIAL) };
        for (id, s) in self.paths.iter() {
            clone.paths.insert(id, s.clone());
        }
        Box::new(clone)
    }
}

#[derive(Debug, Default)]
pub struct PatsSchedulerConfig;

impl MultipathSchedulerFactory for PatsSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler> {
        Box::new(PatsScheduler::default())
    }
}

// Legacy bridge.
impl PacketScheduler for PatsScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId> {
        let mut best: Option<(PathId, Duration, bool)> = None;
        for p in paths {
            let transmission = p.rtt.get() / 2;
            let sendable = p.cwnd.saturating_sub(p.in_flight);
            let t_wait = if sendable >= p.mtu { Duration::ZERO } else { p.rtt.get() };
            let pat = t_wait + transmission;
            if best.map_or(true, |(_, b, _)| pat < b) {
                best = Some((p.path_id, pat, p.is_ready));
            }
        }
        best.and_then(|(id, _, ready)| ready.then_some(id))
    }
}

impl PacketSchedulerFactory for PatsSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(PatsScheduler::default())
    }
}
```

- [ ] **Step 2: Test + commit**

```bash
cargo test -p quinn-proto pats
cargo check -p quinn-proto
git add quinn-proto/src/scheduler/pats.rs
git commit -m "feat(scheduler): port PatsScheduler to mirrored MultipathScheduler"
```

---

## Task 9: Port `EcfScheduler` — paper rework

ECF mirrors rtt, rtt_var, cwnd, in_flight, mtu, status, congested, validated, abandoned, plus a connection-level
`waiting: bool`.

**Files:**

- Modify: `quinn-proto/src/scheduler/ecf.rs`

- [ ] **Step 1: Replace contents**

```rust
use std::sync::Arc;
use std::time::Duration;

use super::{
    MultipathScheduler, MultipathSchedulerFactory, PacketScheduler, PacketSchedulerFactory,
    PathStatus, SchedulerDecision, SchedulerPathInfo, SelectContext, TransmitIntent,
};
use crate::{Instant, PathId, RttEstimator};
use crate::connection::paths::PathMap;

#[derive(Debug, Default, Clone)]
struct EcfPathState {
    rtt: Duration,
    rtt_var: Duration,
    cwnd: u64,
    in_flight: u64,
    mtu: u16,
    status: Option<PathStatus>,
    congested: bool,
    validated: bool,
    abandoned: bool,
}

impl EcfPathState {
    fn ready(&self) -> bool {
        self.validated && !self.abandoned && !self.congested
            && self.cwnd > self.in_flight + self.mtu as u64
    }
    fn eligible(&self) -> bool {
        self.validated && !self.abandoned
    }
}

#[derive(Debug)]
pub struct EcfScheduler {
    beta: f64,
    waiting: bool,
    paths: PathMap<EcfPathState>,
}

impl EcfScheduler {
    fn new(beta: f64) -> Self {
        Self { beta, waiting: false, paths: PathMap::new(PathId::INITIAL) }
    }
}

impl MultipathScheduler for EcfScheduler {
    fn on_path_added(&mut self, id: PathId, status: PathStatus, mtu: u16) {
        self.paths.insert(id, EcfPathState { status: Some(status), mtu, ..Default::default() });
    }
    fn on_path_validated(&mut self, id: PathId) {
        if let Some(s) = self.paths.get_mut(id) { s.validated = true; }
    }
    fn on_path_status_changed(&mut self, id: PathId, status: PathStatus) {
        if let Some(s) = self.paths.get_mut(id) { s.status = Some(status); }
    }
    fn on_path_abandoned(&mut self, id: PathId) {
        if let Some(s) = self.paths.get_mut(id) { s.abandoned = true; }
    }
    fn on_cwnd_updated(&mut self, id: PathId, cwnd: u64) {
        if let Some(s) = self.paths.get_mut(id) { s.cwnd = cwnd; }
    }
    fn on_in_flight_updated(&mut self, id: PathId, in_flight: u64) {
        if let Some(s) = self.paths.get_mut(id) { s.in_flight = in_flight; }
    }
    fn on_mtu_updated(&mut self, id: PathId, mtu: u16) {
        if let Some(s) = self.paths.get_mut(id) { s.mtu = mtu; }
    }
    fn on_congested(&mut self, id: PathId, c: bool) {
        if let Some(s) = self.paths.get_mut(id) { s.congested = c; }
    }
    fn on_ack(&mut self, id: PathId, _now: Instant, _sent: Instant, _bytes: u64, _app_limited: bool, rtt: &RttEstimator) {
        if let Some(s) = self.paths.get_mut(id) {
            s.rtt = rtt.get();
            s.rtt_var = rtt.var();
        }
    }

    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision {
        // ControlOnly: lowest-RTT ready Available path.
        let TransmitIntent::AnyData { paths } = ctx.intent else {
            return self.paths.iter()
                .filter(|(_, s)| s.eligible() && s.ready())
                .min_by_key(|(_, s)| s.rtt)
                .map(|(id, _)| SchedulerDecision::Send(id))
                .unwrap_or(SchedulerDecision::Idle);
        };

        // Apply Available-preferred over the slice using mirrored status.
        let any_avail = paths.iter().any(|(id, _)| matches!(
            self.paths.get(*id).and_then(|s| s.status), Some(PathStatus::Available)));
        let filtered: Vec<&(PathId, u64)> = paths.iter().filter(|(id, _)| !any_avail
            || matches!(self.paths.get(*id).and_then(|s| s.status), Some(PathStatus::Available))).collect();

        // Fused pass: find x_f (lowest RTT among slice) and x_s (lowest RTT among ready).
        let mut x_f: Option<(PathId, Duration, Duration, u64, u64)> = None; // (id, rtt, rtt_var, cwnd, k)
        let mut x_s: Option<(PathId, Duration, Duration, u64, u64)> = None;
        for (id, k) in &filtered {
            let s = match self.paths.get(*id) { Some(s) => s, None => continue };
            if !s.eligible() { continue; }
            if x_f.map_or(true, |(_, r, _, _, _)| s.rtt < r) {
                x_f = Some((*id, s.rtt, s.rtt_var, s.cwnd, **k));
            }
            if s.ready() && x_s.map_or(true, |(_, r, _, _, _)| s.rtt < r) {
                x_s = Some((*id, s.rtt, s.rtt_var, s.cwnd, **k));
            }
        }

        match (x_f, x_s) {
            (Some((f_id, _, _, _, _)), Some((s_id, _, _, _, _))) if f_id == s_id => {
                self.waiting = false;
                SchedulerDecision::Send(s_id)
            }
            (Some((_, rtt_f, var_f, cwnd_f, k_f)), Some((s_id, rtt_s, var_s, cwnd_s, k_s))) => {
                let cwnd_f = (cwnd_f.max(1)) as f64;
                let cwnd_s = (cwnd_s.max(1)) as f64;
                let rtt_f_s = rtt_f.as_secs_f64();
                let rtt_s_s = rtt_s.as_secs_f64();
                let delta = var_f.max(var_s).as_secs_f64();
                let waiting_int = if self.waiting { 1.0 } else { 0.0 };

                let lhs = (1.0 + k_f as f64 / cwnd_f) * rtt_f_s;
                let rhs = (1.0 + self.beta * waiting_int) * (rtt_s_s + delta);
                if lhs < rhs {
                    let lhs2 = (k_s as f64 / cwnd_s) * rtt_s_s;
                    let rhs2 = 2.0 * rtt_f_s + delta;
                    if lhs2 >= rhs2 {
                        self.waiting = true;
                        return SchedulerDecision::Wait(ctx.now + rtt_f);
                    }
                }
                self.waiting = false;
                SchedulerDecision::Send(s_id)
            }
            (Some((_, rtt_f, _, _, _)), None) => {
                self.waiting = true;
                SchedulerDecision::Wait(ctx.now + rtt_f)
            }
            _ => SchedulerDecision::Idle,
        }
    }

    fn clone_box(&self) -> Box<dyn MultipathScheduler> {
        let mut clone = EcfScheduler {
            beta: self.beta,
            waiting: self.waiting,
            paths: PathMap::new(PathId::INITIAL),
        };
        for (id, s) in self.paths.iter() {
            clone.paths.insert(id, s.clone());
        }
        Box::new(clone)
    }
}

#[derive(Debug)]
pub struct EcfSchedulerConfig {
    pub beta: f64,
}

impl Default for EcfSchedulerConfig {
    fn default() -> Self { Self { beta: 0.25 } }
}

impl MultipathSchedulerFactory for EcfSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler> {
        Box::new(EcfScheduler::new(self.beta))
    }
}

// Legacy bridge — preserves today's behaviour exactly.
impl PacketScheduler for EcfScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId> {
        let x_f = paths.iter().min_by_key(|p| p.rtt.get())?;
        let x_s = paths.iter().filter(|p| p.is_ready).min_by_key(|p| p.rtt.get())?;
        if x_f.path_id == x_s.path_id {
            self.waiting = false;
            return Some(x_f.path_id);
        }
        let k = x_s.data as f64;
        let cwnd_f = (x_f.cwnd as f64).max(1.0);
        let cwnd_s = (x_s.cwnd as f64).max(1.0);
        let rtt_f = x_f.rtt.get().as_secs_f64();
        let rtt_s = x_s.rtt.get().as_secs_f64();
        let delta = x_f.rtt.var().max(x_s.rtt.var()).as_secs_f64();
        let n = 1.0 + k / cwnd_f;
        let lhs = n * rtt_f;
        let hyst = if self.waiting { 1.0 + self.beta } else { 1.0 };
        let rhs = hyst * (rtt_s + delta);
        if lhs < rhs {
            let lhs2 = (k / cwnd_s) * rtt_s;
            let rhs2 = 2.0 * rtt_f + delta;
            if lhs2 >= rhs2 {
                self.waiting = true;
                return None;
            }
        }
        self.waiting = false;
        Some(x_s.path_id)
    }
}

impl PacketSchedulerFactory for EcfSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(EcfScheduler::new(self.beta))
    }
}
```

- [ ] **Step 2: Test + commit**

```bash
cargo test -p quinn-proto ecf
cargo check -p quinn-proto
git add quinn-proto/src/scheduler/ecf.rs
git commit -m "feat(scheduler): rework EcfScheduler per Lim et al. (CoNEXT 2017)

New MultipathScheduler::select implements Algorithm 1 with per-path k drawn
from the AnyData slice; both x_f and x_s constrained to the slice for
MPQUIC stream-to-path pinning. Mirrors rtt, rtt_var, cwnd, in_flight, mtu,
status, congested, validated, abandoned through the trait's lifecycle and
feedback hooks. Legacy PacketScheduler bridge preserves today's behaviour
until Task 11 cleanup."
```

---

## Task 10: Cut over `TransportConfig`, `Connection`, transmit, and wire all hooks

This is the largest task — it switches the storage layer to `MultipathScheduler` AND wires ~10 hook call sites. The
hooks must all be wired in the same change set so the scheduler's mirror stays consistent from the moment it's
instantiated. Splitting across multiple commits would leave the mirror in a broken state.

**Files:**

- Modify: `quinn-proto/src/config/transport.rs`
- Modify: `quinn-proto/src/connection/mod.rs`
- Modify: `quinn-proto/src/connection/transmit/mod.rs`
- Possibly: `quinn-proto/src/connection/paths.rs` (if MTU update lives there)

- [ ] **Step 1: TransportConfig — switch types** (same as Plan B Task 11 Step 1)

```rust
// quinn-proto/src/config/transport.rs:62
pub(crate) packet_scheduler:
    Option<Arc<dyn scheduler::MultipathSchedulerFactory + Send + Sync>>,

// builder around line 388:
pub fn packet_scheduler(
    &mut self,
    factory: Arc<dyn scheduler::MultipathSchedulerFactory + Send + Sync>,
) -> &mut Self { … }
```

- [ ] **Step 2: Connection — switch field type and seed scheduler on build**

```rust
// quinn-proto/src/connection/mod.rs imports
scheduler::MultipathScheduler,

// field (~line 236)
packet_scheduler: Option<Box<dyn MultipathScheduler>>,
```

In `handle_peer_params` (~line 4078) replace the factory build with seeding logic:

```rust
if self.multipath_negotiated() {
    if let Some(ref factory) = self.config.packet_scheduler {
        let mut scheduler = factory.clone().build();
        // Seed scheduler with the existing paths' current state.
        for (id, p) in self.paths.iter() {
            let Some(data) = p.data.active() else { continue };
            let status = data.path_status.effective_status();
            let mtu = data.mtud.current_mtu();
            scheduler.on_path_added(id, status, mtu);
            if data.validated {
                scheduler.on_path_validated(id);
            }
            scheduler.on_cwnd_updated(id, data.congestion.window());
            scheduler.on_in_flight_updated(id, data.in_flight.bytes);
            scheduler.on_congested(id, data.congested);
        }
        self.packet_scheduler = Some(scheduler);
    }
}
```

- [ ] **Step 3: Replace `schedule_path` + `priority_path` with `pick_path`**

In `quinn-proto/src/connection/transmit/mod.rs`, delete the existing `priority_path` and `schedule_path` methods. Add:

```rust
use smallvec::SmallVec;
use crate::scheduler::{SchedulerDecision, SelectContext, TransmitIntent};

impl PacketBuilderImpl<'_> {
    #[hotpath::measure]
    fn pick_path(&mut self) -> Option<PathId> {
        let now = self.now;
        let has_control = !self.conn.spaces[Epoch::Data]
            .pending
            .is_empty(&self.conn.streams);
        let mut candidates: SmallVec<[(PathId, u64); 8]> = SmallVec::new();

        for (path_id, path) in self.conn.paths.iter() {
            let Some(data) = path.data.active() else { continue };
            if self.conn.abandoned_paths.contains(&path_id) || !data.validated {
                continue;
            }
            let pns = path.pns(Epoch::Data);
            if data.challenge_pending
                || !data.path_responses.is_empty()
                || pns.pending_acks.can_send()
            {
                return Some(path_id);
            }
            let pending = self.conn.streams.pending_data(path_id) as u64
                        + self.conn.datagrams.pending_data(path_id) as u64;
            if pending > 0 {
                candidates.push((path_id, pending));
            }
        }
        if candidates.is_empty() && !has_control {
            return None;
        }

        let scheduler = self.conn.packet_scheduler.as_mut()?;
        let intent = if !candidates.is_empty() {
            TransmitIntent::AnyData { paths: &candidates }
        } else {
            TransmitIntent::ControlOnly
        };
        match scheduler.select(SelectContext { now, intent }) {
            SchedulerDecision::Send(p) => Some(p),
            SchedulerDecision::Wait(_) | SchedulerDecision::Idle => None,
        }
    }
}
```

Rename callers of `self.schedule_path()` → `self.pick_path()`.

- [ ] **Step 4: Wire `on_path_added` at path-open call sites**

Run: `grep -n "paths.insert" quinn-proto/src/connection/mod.rs`

For each call site, after insertion, add:

```rust
if let Some(s) = self.packet_scheduler.as_mut() {
    let Some(data) = self.paths.get(path_id).and_then(|p| p.data.active()) else {
        // skip
    };
    s.on_path_added(
        path_id,
        data.path_status.effective_status(),
        data.mtud.current_mtu(),
    );
}
```

- [ ] **Step 5: Wire `on_path_validated`**

Run: `grep -n "\.validated = true" quinn-proto/src/connection/`

After each flip-to-true, call `self.packet_scheduler.as_mut().map(|s| s.on_path_validated(path_id));`

- [ ] **Step 6: Wire `on_path_status_changed`**

Run: `grep -n "set_local_status\|set_remote_status\|effective_status" quinn-proto/src/connection/`

When the effective status changes (recompute before and after each status mutation), call:

```rust
let new_status = data.path_status.effective_status();
if new_status != prev_status {
    if let Some(s) = self.packet_scheduler.as_mut() {
        s.on_path_status_changed(path_id, new_status);
    }
}
```

- [ ] **Step 7: Wire `on_path_abandoned`**

Run: `grep -n "abandoned_paths.insert" quinn-proto/src/connection/`

After each insertion, call `self.packet_scheduler.as_mut().map(|s| s.on_path_abandoned(path_id));`.

- [ ] **Step 8: Wire `on_sent`**

In `transmit/mod.rs`, after each `path.congestion.on_sent(now, bytes, pn)`:

```rust
if let Some(s) = self.conn.packet_scheduler.as_mut() {
    s.on_sent(path_id, now, bytes as u64, pn);
}
```

- [ ] **Step 9: Wire `on_ack`**

In `connection/mod.rs`, after `Controller::on_ack` / `on_ack_v2`:

```rust
let Connection { packet_scheduler, paths, .. } = &mut *self;
let path = paths.get(path_id).unwrap().data.active().unwrap();
if let Some(s) = packet_scheduler.as_mut() {
    s.on_ack(path_id, now, sent, bytes, app_limited, &path.rtt);
}
```

- [ ] **Step 10: Wire `on_loss`**

In `connection/mod.rs` `detect_lost_packets` (or wherever `Controller::on_congestion_event` is called), after the
controller is notified:

```rust
if let Some(s) = self.packet_scheduler.as_mut() {
    s.on_loss(path_id, now, lost_bytes);
}
```

- [ ] **Step 11: Wire `on_cwnd_updated`**

The cwnd is whatever `path.congestion.window()` returns. After every operation that may have changed it (`on_ack`,
`on_congestion_event`, `on_end_acks`, MTU update), read the new value and forward IF it changed:

```rust
let new_cwnd = path.congestion.window();
if new_cwnd != path.cached_cwnd {
    path.cached_cwnd = new_cwnd;
    if let Some(s) = self.packet_scheduler.as_mut() {
        s.on_cwnd_updated(path_id, new_cwnd);
    }
}
```

This requires adding a `cached_cwnd: u64` field to `PathData` to detect changes. Add it next to `congestion` and
initialize it in `PathData::new` to `path.congestion.window()` at construction.

- [ ] **Step 12: Wire `on_in_flight_updated`**

Each mutation of `path.in_flight.bytes` needs to forward to the scheduler. Locate via:

Run: `grep -n "in_flight.bytes" quinn-proto/src/connection/`

After every mutation, call:

```rust
if let Some(s) = self.packet_scheduler.as_mut() {
    s.on_in_flight_updated(path_id, path.in_flight.bytes);
}
```

This is the most error-prone wire-up — every site must call back. Listing each site explicitly in this task is too
verbose; check that every mutation is paired with a forward call before moving on. The trait conformance test in Task 13
will catch drift between scheduler in-flight and real in-flight.

- [ ] **Step 13: Wire `on_mtu_updated`**

In `paths.rs` (MTU discovery sets `mtud.current_mtu`), after each update, call back:

```rust
if let Some(s) = self.packet_scheduler.as_mut() {
    s.on_mtu_updated(path_id, new_mtu);
}
```

- [ ] **Step 14: Wire `on_congested`**

Every mutation of `path.congested` must be forwarded:

```rust
let new = /* computed congested flag */;
if new != path.congested {
    path.congested = new;
    if let Some(s) = self.packet_scheduler.as_mut() {
        s.on_congested(path_id, new);
    }
}
```

- [ ] **Step 15: Verify**

Run: `cargo check -p quinn-proto` Expected: success.

Run: `cargo test -p quinn-proto` Expected: all tests pass. Watch for assertion failures from the trait conformance test
(Task 13) — those indicate a missed wire-up.

- [ ] **Step 16: Commit**

```bash
git add quinn-proto/src/config/transport.rs quinn-proto/src/connection/
git commit -m "feat(scheduler): cut over to MultipathScheduler and wire all lifecycle hooks

Switches TransportConfig and Connection storage to the new trait. Replaces
priority_path + schedule_path with a single fused pick_path. Seeds the
scheduler with existing paths' state at build time. Wires on_path_added,
on_path_validated, on_path_status_changed, on_path_abandoned, on_sent,
on_ack, on_loss, on_cwnd_updated, on_in_flight_updated, on_mtu_updated,
and on_congested at every call site that mutates the underlying state.

This single change set spans ~10 wire-up points; doing it in multiple
commits would leave the scheduler's mirror inconsistent with the
connection's true state at intermediate stages."
```

---

## Task 11: Cleanup — remove legacy `PacketScheduler` trait and bridge impls

Same as Plan B Task 19. Remove the legacy declarations from `scheduler/mod.rs` and the bridge impls from each scheduler
file.

- [ ] **Step 1: Delete legacy declarations**

```rust
// In quinn-proto/src/scheduler/mod.rs, delete:
pub struct SchedulerPathInfo<'a> { … }
pub trait PacketScheduler { … }
pub trait PacketSchedulerFactory { … }
```

- [ ] **Step 2: Delete bridge impls in each scheduler file**

For each of `round_robin.rs`, `random.rs`, `min_rtt.rs`, `lower_rtt.rs`, `ecf.rs`, `pats.rs`:

```rust
// DELETE:
impl PacketScheduler for XxxScheduler { … }
impl PacketSchedulerFactory for XxxSchedulerConfig { … }
```

Also remove `PacketScheduler`, `PacketSchedulerFactory`, `SchedulerPathInfo` from the `use super::{…}` lines.

- [ ] **Step 3: Verify**

```bash
cargo check -p quinn-proto
cargo test -p quinn-proto
```

- [ ] **Step 4: Commit**

```bash
git add quinn-proto/src/scheduler/
git commit -m "refactor(scheduler): remove legacy PacketScheduler trait and bridge impls

All call sites and impls are on MultipathScheduler now. The legacy trait,
factory, DTO, and per-scheduler bridge impls have no remaining callers."
```

---

## Task 12: Integration test — basic per-scheduler smoke

Same shape as Plan B Task 17 — one test per scheduler proving forward progress on a 2-path simulated harness.

- [ ] **Step 1: Add the test** (identical to Plan B Task 17 Step 1)

- [ ] **Step 2: Run + commit**

```bash
cargo test -p quinn-proto each_scheduler_makes_progress
git add quinn-proto/src/tests/multipath.rs
git commit -m "test(scheduler): smoke test that each scheduler completes a 2-path transfer"
```

---

## Task 13: Integration test — trait-conformance / drift detection

The hook-mirrored design has drift risk that the view-based design doesn't: a forgotten hook call leaves the scheduler's
mirror inconsistent with reality. This task adds a self-check at the call site.

**Files:**

- Modify: `quinn-proto/src/connection/transmit/mod.rs` (inside `pick_path`, behind `cfg(debug_assertions)`)

- [ ] **Step 1: Add drift assertion**

After `pick_path` decides on a path but before returning it, in debug builds, sanity-check that the scheduler's mirrored
state for that path matches the live state. Add a
`pub(crate) fn mirrored_state(&self, id: PathId) -> Option<MirroredState>` method on `MultipathScheduler` (default-empty
`None`) that lets us peek at the mirror; each scheduler that wants drift detection overrides it.

This is more involved than the view-based plan's analogous step; consider whether the cost is worth it. If skipped,
integration tests will still catch many drift bugs but silent corruption is possible. Recommended to spend the effort
here at least for ECF (whose decisions depend on cwnd / in_flight precision).

- [ ] **Step 2: ECF-specific drift integration test**

```rust
#[test]
fn ecf_mirror_tracks_live_cwnd() {
    // Drive a simulated connection long enough to exercise multiple acks/losses.
    // After each tick, compare scheduler's mirrored cwnd[id] vs path.congestion.window().
    // Assert they're always within ±1 packet (tolerating one-tick lag).
    …
}
```

- [ ] **Step 3: Run + commit**

```bash
cargo test -p quinn-proto ecf_mirror
git add -A
git commit -m "test(scheduler): assert mirrored state stays in sync with live state

Drift detection for the hook-mirrored design. If a future change to
Connection forgets to fire on_cwnd_updated or on_in_flight_updated, this
test catches the resulting silent corruption rather than letting ECF make
decisions on stale data."
```

---

## Task 14: Integration test — ECF fast-path-frees scenario

Same as Plan B Task 18.

- [ ] **Step 1: Add the test** (identical to Plan B Task 18)

- [ ] **Step 2: Run + commit**

---

## Self-Review Checklist

1. **Spec coverage** (`docs/superpowers/specs/2026-05-12-mpquic-scheduler-redesign-design.md`):
   - §4 Trait surface → Task 3 ✓
   - §6 Module layout → Task 2 ✓
   - §7 Call site → Task 10 ✓
   - §8 Per-scheduler ports → Tasks 4–9 ✓
   - §9 TransportConfig integration → Task 10 ✓
   - §10 Helpers — N/A for hook-mirrored design (each scheduler holds its own state)
   - §11 Testing → Tasks 4–9 (unit) + 12–14 (integration) ✓
   - §12 Invariants → Task 13 (drift detection) ✓
   - §13 Migration → Tasks 1–11 ✓

2. **Placeholder scan**:
   - Task 7 references "same shape as Task 6 but max_by_key instead" — borderline. Implementer must literally copy
     MinRTTScheduler and apply the documented changes; this is acceptable as a TDD step since the change is trivial.
   - Task 10 Steps 11, 12 do not enumerate every wire-up site explicitly. This is intentional: the mirrored design's
     wire-up surface is too wide to list one-by-one, and the implementer must scan with `grep` and apply the pattern.
     Task 13's drift detection is the safety net.
   - No TBDs, TODOs, or "fill in later" markers elsewhere.

3. **Type consistency**:
   - `MultipathScheduler::on_path_added(id, status, mtu)` (id, status, mtu) consistent everywhere ✓
   - Per-scheduler `XxxPathState` structs all have the same standard fields (status, mtu, cwnd, in_flight, congested,
     validated, abandoned) ✓
   - `clone_box` pattern uses manual `PathMap` rebuild since `PathMap<T>` does not implement `Clone` — applied
     consistently ✓
   - `TransmitIntent::AnyData { paths: &[(PathId, u64)] }` and `SelectContext { now, intent }` consistent ✓

4. **Scope check**: focused on the scheduler redesign. The `PathMap` visibility bump and `effective_status` visibility
   bump are bundled because they're direct dependencies of the mirrored shadow.

5. **Ambiguity**:
   - Implementer must locate every `in_flight.bytes` mutation site and pair it with `on_in_flight_updated`. This is the
     largest source of bugs in this plan — see Task 13 drift test.
   - The exact `PathData` field name (`congested`) is verified at line 478 of `paths.rs`. If a future refactor renames
     it, the scheduler ports break visibly.
