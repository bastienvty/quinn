# MPQUIC scheduler view-based redesign — implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace `quinn-proto`'s `PacketScheduler` trait with a `MultipathScheduler` trait that receives a live
`&dyn PathView` at decision time, eliminate `SchedulerPathInfo`, port the six existing schedulers, and rework ECF per
the original paper (Lim et al., CoNEXT 2017).

**Architecture:** A `PathView` trait exposes live borrowed access to per-path RTT / cwnd / in*flight / MTU / status /
congested. One concrete impl, `ConnectionPathView`, lives inside `connection/` and is built on the stack per `select`
call. `MultipathScheduler` stays object-safe (`Box<dyn
*>` storage preserved). Lifecycle (`on_path_added`/`on_path_abandoned`) and per-packet feedback (`on_sent`/`on_ack`/`on_loss`)
are opt-in hooks with empty defaults; the six existing schedulers override none of them.

**Tech Stack:** Rust 2024 edition, `quinn-proto`. `smallvec` for stack-allocated candidate slice (already a transitive
dep). No new external dependencies.

**Spec:** `docs/superpowers/specs/2026-05-12-mpquic-scheduler-view-based-design.md`

---

## File Structure

**Created:**

- `quinn-proto/src/connection/path_view.rs` — `ConnectionPathView<'a>`: holds `&PathMap<Path>` + `&FxHashSet<PathId>`,
  implements `PathView`. Crate-private.

**Renamed in place (file move, contents rewritten in Task 4):**

- `quinn-proto/src/scheduler.rs` → `quinn-proto/src/scheduler/mod.rs`

**Modified (per-scheduler impl files — each gets a new `impl MultipathScheduler` block, factory keeps its public
name):**

- `quinn-proto/src/scheduler/round_robin.rs`
- `quinn-proto/src/scheduler/random.rs`
- `quinn-proto/src/scheduler/min_rtt.rs`
- `quinn-proto/src/scheduler/lower_rtt.rs`
- `quinn-proto/src/scheduler/ecf.rs` (paper rework — algorithm replaced)
- `quinn-proto/src/scheduler/pats.rs`

**Modified (Connection / config / transmit):**

- `quinn-proto/src/connection/paths.rs` — visibility bump for `effective_status`.
- `quinn-proto/src/connection/mod.rs` — register `mod path_view;`; switch `packet_scheduler` field type; wire `on_ack` +
  `on_loss` callbacks.
- `quinn-proto/src/connection/transmit/mod.rs` — replace `priority_path` + `schedule_path` with single `pick_path`; wire
  `on_sent` callback.
- `quinn-proto/src/config/transport.rs` — switch `packet_scheduler` field + builder method to
  `MultipathSchedulerFactory`.

**Modified (tests):**

- `quinn-proto/src/tests/multipath.rs` — add at least one integration test per scheduler.

---

## Task 1: Promote `effective_status` to `pub(crate)`

**Files:**

- Modify: `quinn-proto/src/connection/paths.rs` (around line 1226)

- [ ] **Step 1: Locate the method**

Run: `grep -n "pub(super) fn effective_status" quinn-proto/src/connection/paths.rs` Expected: one match, around
line 1226.

- [ ] **Step 2: Change visibility**

Edit `quinn-proto/src/connection/paths.rs`:

```rust
// Before:
pub(super) fn effective_status(&self) -> PathStatusType {

// After:
pub(crate) fn effective_status(&self) -> PathStatusType {
```

- [ ] **Step 3: Verify**

Run: `cargo check -p quinn-proto` Expected: success, no new warnings.

- [ ] **Step 4: Commit**

```bash
git add quinn-proto/src/connection/paths.rs
git commit -m "refactor(paths): promote PathStatusState::effective_status to pub(crate)

The new scheduler PathView trait reads per-path effective status from
connection/path_view.rs (a sibling crate-private module of paths.rs).
Promotion is required and exposes no new API to downstream crates."
```

---

## Task 2: Rename `scheduler.rs` → `scheduler/mod.rs`

**Files:**

- Move: `quinn-proto/src/scheduler.rs` → `quinn-proto/src/scheduler/mod.rs`

- [ ] **Step 1: Move with git**

Run: `git mv quinn-proto/src/scheduler.rs quinn-proto/src/scheduler/mod.rs`

- [ ] **Step 2: Verify**

Run: `cargo check -p quinn-proto` Expected: success.

- [ ] **Step 3: Commit**

```bash
git add -A
git commit -m "refactor(scheduler): rename scheduler.rs to scheduler/mod.rs

Mechanical move only. Prepares the directory layout to host the new trait
surface, helpers, and test fixtures in mod.rs in subsequent tasks."
```

---

## Task 3: Add `ConnectionPathView` skeleton (not yet registered)

**Files:**

- Create: `quinn-proto/src/connection/path_view.rs`

- [ ] **Step 1: Create the file**

Create `quinn-proto/src/connection/path_view.rs`:

```rust
//! Live, borrowed view of per-path state, handed to the scheduler.
//!
//! The view holds references into the connection's `PathMap<Path>` and
//! `abandoned_paths` set. It is created on the stack per `select` call and
//! discarded immediately after; nothing about it survives across mutation
//! of the connection's path state.

use rustc_hash::FxHashSet;

use crate::PathId;
use crate::connection::paths::{Path, PathData, PathMap};
use crate::scheduler::{PathStatus, PathView};
use crate::RttEstimator;

pub(crate) struct ConnectionPathView<'a> {
    paths: &'a PathMap<Path>,
    abandoned: &'a FxHashSet<PathId>,
}

impl<'a> ConnectionPathView<'a> {
    pub(crate) fn new(paths: &'a PathMap<Path>, abandoned: &'a FxHashSet<PathId>) -> Self {
        Self { paths, abandoned }
    }

    /// Resolves a live `&PathData`. The trait contract is that a scheduler
    /// queries only ids it observed via `iter_eligible` (under `ControlOnly`)
    /// or via the `AnyData` slice (under `AnyData`) — both built from the same
    /// eligibility filter — so `active()` here is `Some`. A panic is a contract
    /// bug.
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

- [ ] **Step 2: Do NOT yet register the module**

The file exists but is not declared in `connection/mod.rs`. We register it in Task 11 after `PathView` is defined in
`scheduler/mod.rs`. Until then this file is dead code.

- [ ] **Step 3: Verify the file compiles when imported (no-op for now)**

Run: `cargo check -p quinn-proto` Expected: success (the file isn't reached by the module tree yet).

- [ ] **Step 4: Commit**

```bash
git add quinn-proto/src/connection/path_view.rs
git commit -m "feat(connection): add ConnectionPathView (unregistered)

Concrete impl of the upcoming scheduler::PathView trait. Holds references
into the live PathMap<Path> and abandoned set and exposes the per-path
metrics the trait requires. The module is not yet declared in connection/
mod.rs; that happens once PathView is defined in scheduler/mod.rs."
```

---

## Task 4: Define new trait surface, helpers, and test fixtures

**Files:**

- Modify: `quinn-proto/src/scheduler/mod.rs`
- Add `mod path_view;` line in `quinn-proto/src/connection/mod.rs` (so Task 3's file is now reached)

- [ ] **Step 1: Replace `scheduler/mod.rs` contents**

Open `quinn-proto/src/scheduler/mod.rs`. The current file declares the six sub-modules and the old `PacketScheduler`
trait. Keep the sub-module declarations and the old trait (we'll remove it in the cleanup task), and ADD the new types
alongside.

New top of `quinn-proto/src/scheduler/mod.rs`:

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

/// Per-path status (Available vs Backup), re-exported for scheduler use.
pub use crate::connection::PathStatusType as PathStatus;

// ============================================================================
// New view-based trait surface
// ============================================================================

/// Live, borrowed view of the connection's per-path state.
///
/// The concrete impl (`ConnectionPathView`) lives inside `connection/` and is
/// constructed on the stack once per `select` call. There is no per-path DTO;
/// every accessor reads live `PathData`.
pub trait PathView {
    fn iter_eligible(&self) -> Box<dyn Iterator<Item = PathId> + '_>;
    fn rtt       (&self, id: PathId) -> &RttEstimator;
    fn cwnd      (&self, id: PathId) -> u64;
    fn in_flight (&self, id: PathId) -> u64;
    fn mtu       (&self, id: PathId) -> u16;
    fn status    (&self, id: PathId) -> PathStatus;
    fn congested (&self, id: PathId) -> bool;
}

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
    pub paths: &'a dyn PathView,
}

pub trait MultipathScheduler: Send + Sync + Debug {
    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision;
    fn clone_box(&self) -> Box<dyn MultipathScheduler>;

    fn on_path_added    (&mut self, _id: PathId) {}
    fn on_path_abandoned(&mut self, _id: PathId) {}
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

// ----------------------------------------------------------------------------
// Helpers used by ports
// ----------------------------------------------------------------------------

/// True if the path has cwnd headroom for at least one MSS and isn't congested.
pub(super) fn is_ready(view: &dyn PathView, id: PathId) -> bool {
    view.cwnd(id) > view.in_flight(id) + view.mtu(id) as u64 && !view.congested(id)
}

/// Yield only Available paths if any exist; otherwise yield all.
/// Implements the call-site "Available preferred over Backup" rule.
pub(super) fn prefer_available<I, T>(
    iter: I,
    view: &dyn PathView,
) -> impl Iterator<Item = (PathId, T)>
where
    I: Iterator<Item = (PathId, T)> + Clone,
{
    let has_available = iter
        .clone()
        .any(|(id, _)| matches!(view.status(id), PathStatus::Available));
    iter.filter(move |(id, _)| {
        !has_available || matches!(view.status(*id), PathStatus::Available)
    })
}

// ============================================================================
// Legacy trait — kept until Task 19 cleanup
// ============================================================================

/// Per-path metrics for scheduling decisions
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

// ============================================================================
// Test fixtures
// ============================================================================

#[cfg(test)]
pub(crate) mod test_helpers {
    use std::time::Duration;
    use super::*;

    /// In-memory stub `PathView` for unit tests.
    pub(crate) struct StubView {
        pub paths: Vec<StubPath>,
    }

    pub(crate) struct StubPath {
        pub id: PathId,
        pub rtt: RttEstimator,
        pub cwnd: u64,
        pub in_flight: u64,
        pub mtu: u16,
        pub status: PathStatus,
        pub congested: bool,
        pub eligible: bool,
    }

    impl StubPath {
        pub fn new(id: u32, rtt_ms: u64, cwnd: u64, mtu: u16) -> Self {
            let mut rtt = RttEstimator::new(Duration::from_millis(rtt_ms));
            // Seed rtt sample so var() is non-zero where the algorithm needs it.
            rtt.update(Duration::ZERO, Duration::from_millis(rtt_ms));
            Self {
                id: PathId(id),
                rtt,
                cwnd,
                in_flight: 0,
                mtu,
                status: PathStatus::Available,
                congested: false,
                eligible: true,
            }
        }
    }

    impl PathView for StubView {
        fn iter_eligible(&self) -> Box<dyn Iterator<Item = PathId> + '_> {
            Box::new(
                self.paths
                    .iter()
                    .filter(|p| p.eligible)
                    .map(|p| p.id),
            )
        }
        fn rtt(&self, id: PathId) -> &RttEstimator {
            &self.paths.iter().find(|p| p.id == id).unwrap().rtt
        }
        fn cwnd(&self, id: PathId) -> u64 {
            self.paths.iter().find(|p| p.id == id).unwrap().cwnd
        }
        fn in_flight(&self, id: PathId) -> u64 {
            self.paths.iter().find(|p| p.id == id).unwrap().in_flight
        }
        fn mtu(&self, id: PathId) -> u16 {
            self.paths.iter().find(|p| p.id == id).unwrap().mtu
        }
        fn status(&self, id: PathId) -> PathStatus {
            self.paths.iter().find(|p| p.id == id).unwrap().status
        }
        fn congested(&self, id: PathId) -> bool {
            self.paths.iter().find(|p| p.id == id).unwrap().congested
        }
    }
}
```

- [ ] **Step 2: Register `path_view` module so Task 3's file is reachable**

Edit `quinn-proto/src/connection/mod.rs`: find the existing `mod` declarations near the top and add:

```rust
mod path_view;
```

- [ ] **Step 3: Verify**

Run: `cargo check -p quinn-proto` Expected: success. There may be warnings about `ConnectionPathView::new` being unused
— that's fine, it will be used in Task 12.

- [ ] **Step 4: Run any existing tests to confirm no regression**

Run: `cargo test -p quinn-proto --lib` Expected: all existing tests pass.

- [ ] **Step 5: Commit**

```bash
git add quinn-proto/src/scheduler/mod.rs quinn-proto/src/connection/mod.rs
git commit -m "feat(scheduler): introduce PathView, MultipathScheduler trait + helpers

Adds the view-based trait surface alongside the existing PacketScheduler
trait so the six impls can be ported one at a time without breaking the
build. Adds two helpers (is_ready, prefer_available) and a StubView test
fixture for unit tests. Registers connection::path_view so the
ConnectionPathView impl is now reachable. The legacy PacketScheduler /
PacketSchedulerFactory / SchedulerPathInfo definitions remain in place
until Task 19 cleanup."
```

---

## Task 5: Port `RoundRobinScheduler`

**Files:**

- Modify: `quinn-proto/src/scheduler/round_robin.rs`

- [ ] **Step 1: Replace contents**

Replace the contents of `quinn-proto/src/scheduler/round_robin.rs` with:

```rust
use std::sync::Arc;

use super::{
    MultipathScheduler, MultipathSchedulerFactory, PacketScheduler, PacketSchedulerFactory,
    PathStatus, SchedulerDecision, SchedulerPathInfo, SelectContext, TransmitIntent,
    is_ready, prefer_available,
};
use crate::PathId;

/// Cycles through ready paths in round-robin fashion, keying on `PathId` so
/// rotation stays stable when paths are added, abandoned, or filtered between
/// calls.
#[derive(Debug, Default)]
pub struct RoundRobinScheduler {
    last_path_id: Option<PathId>,
}

impl MultipathScheduler for RoundRobinScheduler {
    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision {
        let view = ctx.paths;

        // Build the candidate id set:
        // - AnyData: drawn from the per-path slice.
        // - ControlOnly: drawn from `view.iter_eligible()`.
        let raw: Vec<(PathId, ())> = match ctx.intent {
            TransmitIntent::AnyData { paths } => paths.iter().map(|(id, _)| (*id, ())).collect(),
            TransmitIntent::ControlOnly => view.iter_eligible().map(|id| (id, ())).collect(),
        };

        // Filter to ready, then apply Available-preferred status policy.
        let ready: Vec<(PathId, ())> = raw.into_iter().filter(|(id, _)| is_ready(view, *id)).collect();
        let pool: Vec<PathId> = prefer_available(ready.into_iter(), view)
            .map(|(id, _)| id)
            .collect();

        if pool.is_empty() {
            return SchedulerDecision::Idle;
        }

        // Pick the smallest id strictly greater than last_path_id, wrap to smallest.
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
        Box::new(RoundRobinScheduler {
            last_path_id: self.last_path_id,
        })
    }
}

#[derive(Debug)]
pub struct RoundRobinSchedulerConfig;

impl MultipathSchedulerFactory for RoundRobinSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler> {
        Box::new(RoundRobinScheduler::default())
    }
}

// ----- Legacy bridge kept until Task 19 cleanup -----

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

// ----- Unit tests -----

#[cfg(test)]
mod tests {
    use std::time::Instant;
    use super::*;
    use crate::scheduler::test_helpers::{StubPath, StubView};

    fn ctx<'a>(now: Instant, paths: &'a [(PathId, u64)], view: &'a StubView) -> SelectContext<'a> {
        SelectContext {
            now,
            intent: TransmitIntent::AnyData { paths },
            paths: view,
        }
    }

    #[test]
    fn rotates_through_three_ready_paths() {
        let view = StubView {
            paths: vec![
                StubPath::new(1, 50, 100_000, 1200),
                StubPath::new(2, 50, 100_000, 1200),
                StubPath::new(3, 50, 100_000, 1200),
            ],
        };
        let candidates = [(PathId(1), 5000u64), (PathId(2), 5000), (PathId(3), 5000)];
        let mut s = RoundRobinScheduler::default();
        let now = Instant::now();

        // First pick: smallest id.
        let SchedulerDecision::Send(p) = s.select(ctx(now, &candidates, &view)) else { panic!() };
        assert_eq!(p, PathId(1));

        let SchedulerDecision::Send(p) = s.select(ctx(now, &candidates, &view)) else { panic!() };
        assert_eq!(p, PathId(2));

        let SchedulerDecision::Send(p) = s.select(ctx(now, &candidates, &view)) else { panic!() };
        assert_eq!(p, PathId(3));

        // Wraps.
        let SchedulerDecision::Send(p) = s.select(ctx(now, &candidates, &view)) else { panic!() };
        assert_eq!(p, PathId(1));
    }

    #[test]
    fn prefers_available_over_backup() {
        let mut view = StubView {
            paths: vec![
                StubPath::new(1, 50, 100_000, 1200),
                StubPath::new(2, 50, 100_000, 1200),
            ],
        };
        view.paths[0].status = PathStatus::Backup;
        let candidates = [(PathId(1), 5000u64), (PathId(2), 5000)];
        let mut s = RoundRobinScheduler::default();
        let now = Instant::now();
        let SchedulerDecision::Send(p) = s.select(ctx(now, &candidates, &view)) else { panic!() };
        assert_eq!(p, PathId(2));
    }

    #[test]
    fn idle_when_all_congested() {
        let mut view = StubView {
            paths: vec![StubPath::new(1, 50, 100_000, 1200)],
        };
        view.paths[0].congested = true;
        let candidates = [(PathId(1), 5000u64)];
        let mut s = RoundRobinScheduler::default();
        assert!(matches!(
            s.select(ctx(Instant::now(), &candidates, &view)),
            SchedulerDecision::Idle
        ));
    }
}
```

- [ ] **Step 2: Run the new tests (should fail until we trigger compilation)**

Run: `cargo test -p quinn-proto round_robin -- --nocapture` Expected: builds and passes.

- [ ] **Step 3: Verify whole crate still compiles**

Run: `cargo check -p quinn-proto` Expected: success.

- [ ] **Step 4: Commit**

```bash
git add quinn-proto/src/scheduler/round_robin.rs
git commit -m "feat(scheduler): port RoundRobinScheduler to MultipathScheduler trait

Implements the view-based MultipathScheduler trait alongside the legacy
PacketScheduler. Uses is_ready + prefer_available helpers. Adds unit tests
covering rotation, Available-over-Backup, and the all-congested Idle path.
The legacy impl block stays in place; it's removed in Task 19 cleanup."
```

---

## Task 6: Port `RandomScheduler`

**Files:**

- Modify: `quinn-proto/src/scheduler/random.rs`

- [ ] **Step 1: Replace contents**

```rust
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::sync::Arc;

use super::{
    MultipathScheduler, MultipathSchedulerFactory, PacketScheduler, PacketSchedulerFactory,
    SchedulerDecision, SchedulerPathInfo, SelectContext, TransmitIntent,
    is_ready, prefer_available,
};
use crate::PathId;

#[derive(Debug)]
pub struct RandomScheduler {
    rng: StdRng,
}

impl RandomScheduler {
    pub fn new(seed: u64) -> Self {
        Self {
            rng: StdRng::seed_from_u64(seed),
        }
    }

    pub fn from_entropy() -> Self {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        std::time::SystemTime::now().hash(&mut hasher);
        std::thread::current().id().hash(&mut hasher);
        Self {
            rng: StdRng::seed_from_u64(hasher.finish()),
        }
    }
}

impl MultipathScheduler for RandomScheduler {
    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision {
        let view = ctx.paths;
        let raw: Vec<(PathId, ())> = match ctx.intent {
            TransmitIntent::AnyData { paths } => paths.iter().map(|(id, _)| (*id, ())).collect(),
            TransmitIntent::ControlOnly => view.iter_eligible().map(|id| (id, ())).collect(),
        };
        let ready: Vec<_> = raw.into_iter().filter(|(id, _)| is_ready(view, *id)).collect();
        let pool: Vec<PathId> = prefer_available(ready.into_iter(), view).map(|(id, _)| id).collect();
        if pool.is_empty() {
            return SchedulerDecision::Idle;
        }
        let idx = self.rng.random_range(0..pool.len());
        SchedulerDecision::Send(pool[idx])
    }

    fn clone_box(&self) -> Box<dyn MultipathScheduler> {
        Box::new(RandomScheduler {
            rng: self.rng.clone(),
        })
    }
}

#[derive(Debug)]
pub struct RandomSchedulerConfig {
    seed: Option<u64>,
}

impl RandomSchedulerConfig {
    pub fn new() -> Self {
        Self { seed: None }
    }
    pub fn with_seed(seed: u64) -> Self {
        Self { seed: Some(seed) }
    }
}

impl Default for RandomSchedulerConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl MultipathSchedulerFactory for RandomSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler> {
        match self.seed {
            Some(seed) => Box::new(RandomScheduler::new(seed)),
            None => Box::new(RandomScheduler::from_entropy()),
        }
    }
}

// ----- Legacy bridge -----

impl PacketScheduler for RandomScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId> {
        let ready: Vec<_> = paths.iter().filter(|p| p.is_ready).collect();
        if ready.is_empty() {
            return None;
        }
        let idx = self.rng.random_range(0..ready.len());
        Some(ready[idx].path_id)
    }
}

impl PacketSchedulerFactory for RandomSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        match self.seed {
            Some(seed) => Box::new(RandomScheduler::new(seed)),
            None => Box::new(RandomScheduler::from_entropy()),
        }
    }
}

// ----- Tests -----

#[cfg(test)]
mod tests {
    use std::time::Instant;
    use super::*;
    use crate::scheduler::test_helpers::{StubPath, StubView};

    #[test]
    fn picks_one_of_the_ready_paths() {
        let view = StubView {
            paths: vec![
                StubPath::new(1, 50, 100_000, 1200),
                StubPath::new(2, 50, 100_000, 1200),
            ],
        };
        let candidates = [(PathId(1), 5000u64), (PathId(2), 5000)];
        let mut s = RandomScheduler::new(42);
        let SchedulerDecision::Send(p) = s.select(SelectContext {
            now: Instant::now(),
            intent: TransmitIntent::AnyData { paths: &candidates },
            paths: &view,
        }) else { panic!() };
        assert!(p == PathId(1) || p == PathId(2));
    }
}
```

- [ ] **Step 2: Run tests**

Run: `cargo test -p quinn-proto random_scheduler`

- [ ] **Step 3: Verify build**

Run: `cargo check -p quinn-proto`

- [ ] **Step 4: Commit**

```bash
git add quinn-proto/src/scheduler/random.rs
git commit -m "feat(scheduler): port RandomScheduler to MultipathScheduler trait

Dual-impl pattern matching Task 5. Keeps seed + from_entropy constructors."
```

---

## Task 7: Port `MinRTTScheduler`

**Files:**

- Modify: `quinn-proto/src/scheduler/min_rtt.rs`

- [ ] **Step 1: Replace contents**

```rust
use std::sync::Arc;

use super::{
    MultipathScheduler, MultipathSchedulerFactory, PacketScheduler, PacketSchedulerFactory,
    SchedulerDecision, SchedulerPathInfo, SelectContext, TransmitIntent,
    is_ready, prefer_available,
};
use crate::PathId;

#[derive(Debug, Default)]
pub struct MinRTTScheduler;

impl MultipathScheduler for MinRTTScheduler {
    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision {
        let view = ctx.paths;
        let raw: Vec<(PathId, ())> = match ctx.intent {
            TransmitIntent::AnyData { paths } => paths.iter().map(|(id, _)| (*id, ())).collect(),
            TransmitIntent::ControlOnly => view.iter_eligible().map(|id| (id, ())).collect(),
        };
        let ready: Vec<_> = raw.into_iter().filter(|(id, _)| is_ready(view, *id)).collect();
        prefer_available(ready.into_iter(), view)
            .map(|(id, _)| id)
            .min_by_key(|id| view.rtt(*id).get())
            .map(SchedulerDecision::Send)
            .unwrap_or(SchedulerDecision::Idle)
    }

    fn clone_box(&self) -> Box<dyn MultipathScheduler> {
        Box::new(Self)
    }
}

#[derive(Debug, Default)]
pub struct MinRTTSchedulerConfig;

impl MultipathSchedulerFactory for MinRTTSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler> {
        Box::new(MinRTTScheduler)
    }
}

// ----- Legacy bridge -----

impl PacketScheduler for MinRTTScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId> {
        paths
            .iter()
            .filter(|p| p.is_ready)
            .min_by_key(|p| p.rtt.get())
            .map(|p| p.path_id)
    }
}

impl PacketSchedulerFactory for MinRTTSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(MinRTTScheduler)
    }
}

// ----- Tests -----

#[cfg(test)]
mod tests {
    use std::time::Instant;
    use super::*;
    use crate::scheduler::test_helpers::{StubPath, StubView};

    #[test]
    fn picks_lowest_rtt() {
        let view = StubView {
            paths: vec![
                StubPath::new(1, 100, 100_000, 1200),
                StubPath::new(2, 30, 100_000, 1200),
                StubPath::new(3, 60, 100_000, 1200),
            ],
        };
        let candidates = [(PathId(1), 5000u64), (PathId(2), 5000), (PathId(3), 5000)];
        let mut s = MinRTTScheduler;
        let SchedulerDecision::Send(p) = s.select(SelectContext {
            now: Instant::now(),
            intent: TransmitIntent::AnyData { paths: &candidates },
            paths: &view,
        }) else { panic!() };
        assert_eq!(p, PathId(2));
    }
}
```

- [ ] **Step 2: Test + check + commit**

```bash
cargo test -p quinn-proto min_rtt
cargo check -p quinn-proto
git add quinn-proto/src/scheduler/min_rtt.rs
git commit -m "feat(scheduler): port MinRTTScheduler to MultipathScheduler trait

Stateless impl; reads view.rtt(id).get() at decision time. Tests cover
the basic lowest-RTT pick."
```

---

## Task 8: Port `LowerRTTScheduler`

**Files:**

- Modify: `quinn-proto/src/scheduler/lower_rtt.rs`

- [ ] **Step 1: Replace contents**

Same shape as min*rtt but picks the \_largest* RTT:

```rust
use std::sync::Arc;

use super::{
    MultipathScheduler, MultipathSchedulerFactory, PacketScheduler, PacketSchedulerFactory,
    SchedulerDecision, SchedulerPathInfo, SelectContext, TransmitIntent,
    is_ready, prefer_available,
};
use crate::PathId;

#[derive(Debug, Default)]
pub struct LowerRTTScheduler;

impl MultipathScheduler for LowerRTTScheduler {
    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision {
        let view = ctx.paths;
        let raw: Vec<(PathId, ())> = match ctx.intent {
            TransmitIntent::AnyData { paths } => paths.iter().map(|(id, _)| (*id, ())).collect(),
            TransmitIntent::ControlOnly => view.iter_eligible().map(|id| (id, ())).collect(),
        };
        let ready: Vec<_> = raw.into_iter().filter(|(id, _)| is_ready(view, *id)).collect();
        prefer_available(ready.into_iter(), view)
            .map(|(id, _)| id)
            .max_by_key(|id| view.rtt(*id).get())
            .map(SchedulerDecision::Send)
            .unwrap_or(SchedulerDecision::Idle)
    }

    fn clone_box(&self) -> Box<dyn MultipathScheduler> {
        Box::new(Self)
    }
}

#[derive(Debug, Default)]
pub struct LowerRTTSchedulerConfig;

impl MultipathSchedulerFactory for LowerRTTSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler> {
        Box::new(LowerRTTScheduler)
    }
}

// ----- Legacy bridge -----

impl PacketScheduler for LowerRTTScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId> {
        paths
            .iter()
            .filter(|p| p.is_ready)
            .max_by_key(|p| p.rtt.get())
            .map(|p| p.path_id)
    }
}

impl PacketSchedulerFactory for LowerRTTSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn PacketScheduler> {
        Box::new(LowerRTTScheduler)
    }
}

// ----- Tests -----

#[cfg(test)]
mod tests {
    use std::time::Instant;
    use super::*;
    use crate::scheduler::test_helpers::{StubPath, StubView};

    #[test]
    fn picks_highest_rtt() {
        let view = StubView {
            paths: vec![
                StubPath::new(1, 100, 100_000, 1200),
                StubPath::new(2, 30, 100_000, 1200),
            ],
        };
        let candidates = [(PathId(1), 5000u64), (PathId(2), 5000)];
        let mut s = LowerRTTScheduler;
        let SchedulerDecision::Send(p) = s.select(SelectContext {
            now: Instant::now(),
            intent: TransmitIntent::AnyData { paths: &candidates },
            paths: &view,
        }) else { panic!() };
        assert_eq!(p, PathId(1));
    }
}
```

- [ ] **Step 2: Test + check + commit**

```bash
cargo test -p quinn-proto lower_rtt
cargo check -p quinn-proto
git add quinn-proto/src/scheduler/lower_rtt.rs
git commit -m "feat(scheduler): port LowerRTTScheduler to MultipathScheduler trait

Stateless comparator scheduler used in experiments. Same shape as
MinRTTScheduler but picks the highest RTT."
```

---

## Task 9: Port `PatsScheduler`

**Files:**

- Modify: `quinn-proto/src/scheduler/pats.rs`

- [ ] **Step 1: Replace contents**

```rust
use std::sync::Arc;
use std::time::Duration;

use super::{
    MultipathScheduler, MultipathSchedulerFactory, PacketScheduler, PacketSchedulerFactory,
    SchedulerDecision, SchedulerPathInfo, SelectContext, TransmitIntent,
    is_ready, prefer_available,
};
use crate::PathId;

/// Packet Arrival Time Based Scheduler (PATS), Gao et al., 2024.
#[derive(Debug, Default)]
pub struct PatsScheduler;

impl MultipathScheduler for PatsScheduler {
    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision {
        let view = ctx.paths;
        let raw: Vec<(PathId, ())> = match ctx.intent {
            TransmitIntent::AnyData { paths } => paths.iter().map(|(id, _)| (*id, ())).collect(),
            TransmitIntent::ControlOnly => view.iter_eligible().map(|id| (id, ())).collect(),
        };
        if raw.is_empty() {
            return SchedulerDecision::Idle;
        }
        let pool: Vec<PathId> = prefer_available(raw.into_iter(), view).map(|(id, _)| id).collect();

        // Compute PAT for each candidate. Pick smallest PAT.
        let mut best: Option<(PathId, Duration, bool)> = None;
        for id in pool {
            let rtt = view.rtt(id).get();
            let cwnd = view.cwnd(id);
            let in_flight = view.in_flight(id);
            let mtu = view.mtu(id) as u64;
            let sendable = cwnd.saturating_sub(in_flight);
            let t_wait = if sendable >= mtu { Duration::ZERO } else { rtt };
            let pat = t_wait + rtt / 2;
            let ready = is_ready(view, id);
            if best.map_or(true, |(_, b, _)| pat < b) {
                best = Some((id, pat, ready));
            }
        }
        match best {
            Some((id, _, true)) => SchedulerDecision::Send(id),
            // Best PAT is on a path that isn't ready right now: wait rather than degrade.
            _ => SchedulerDecision::Idle,
        }
    }

    fn clone_box(&self) -> Box<dyn MultipathScheduler> {
        Box::new(Self)
    }
}

#[derive(Debug, Default)]
pub struct PatsSchedulerConfig;

impl MultipathSchedulerFactory for PatsSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler> {
        Box::new(PatsScheduler)
    }
}

// ----- Legacy bridge -----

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
        Box::new(PatsScheduler)
    }
}

// ----- Tests -----

#[cfg(test)]
mod tests {
    use std::time::Instant;
    use super::*;
    use crate::scheduler::test_helpers::{StubPath, StubView};

    #[test]
    fn picks_path_with_smallest_pat() {
        // Path 1: rtt=100ms, ready (cwnd > in_flight+mtu) → PAT = 50ms
        // Path 2: rtt=30ms,  ready                           → PAT = 15ms
        let view = StubView {
            paths: vec![
                StubPath::new(1, 100, 100_000, 1200),
                StubPath::new(2, 30, 100_000, 1200),
            ],
        };
        let candidates = [(PathId(1), 5000u64), (PathId(2), 5000)];
        let mut s = PatsScheduler;
        let SchedulerDecision::Send(p) = s.select(SelectContext {
            now: Instant::now(),
            intent: TransmitIntent::AnyData { paths: &candidates },
            paths: &view,
        }) else { panic!() };
        assert_eq!(p, PathId(2));
    }
}
```

- [ ] **Step 2: Test + check + commit**

```bash
cargo test -p quinn-proto pats
cargo check -p quinn-proto
git add quinn-proto/src/scheduler/pats.rs
git commit -m "feat(scheduler): port PatsScheduler to MultipathScheduler trait

PAT computation reads cwnd / in_flight / mtu / rtt directly from the
view. Falls back to Idle when the predicted-fastest path isn't ready,
matching today's behaviour."
```

---

## Task 10: Port `EcfScheduler` — paper rework

This is the largest port: the algorithm is rewritten per Lim et al., CoNEXT 2017, using per-path `k` from the `AnyData`
slice and a single fused pass.

**Files:**

- Modify: `quinn-proto/src/scheduler/ecf.rs`

- [ ] **Step 1: Replace contents**

```rust
use std::sync::Arc;
use std::time::Duration;

use super::{
    MultipathScheduler, MultipathSchedulerFactory, PacketScheduler, PacketSchedulerFactory,
    PathStatus, SchedulerDecision, SchedulerPathInfo, SelectContext, TransmitIntent,
    is_ready, prefer_available,
};
use crate::PathId;

/// Earliest Completion First (ECF), Lim et al., CoNEXT 2017, Algorithm 1.
#[derive(Debug)]
pub struct EcfScheduler {
    beta: f64,
    waiting: bool,
}

impl EcfScheduler {
    fn new(beta: f64) -> Self {
        Self { beta, waiting: false }
    }
}

impl MultipathScheduler for EcfScheduler {
    fn select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision {
        let view = ctx.paths;

        // ControlOnly: bypass ECF arbitration; pick lowest-RTT ready Available path.
        let TransmitIntent::AnyData { paths } = ctx.intent else {
            let raw: Vec<(PathId, ())> = view.iter_eligible().map(|id| (id, ())).collect();
            let ready: Vec<_> = raw.into_iter().filter(|(id, _)| is_ready(view, *id)).collect();
            return prefer_available(ready.into_iter(), view)
                .map(|(id, _)| id)
                .min_by_key(|id| view.rtt(*id).get())
                .map(SchedulerDecision::Send)
                .unwrap_or(SchedulerDecision::Idle);
        };

        // Apply Available-over-Backup over the (PathId, u64) slice.
        let after_status: Vec<(PathId, u64)> =
            prefer_available(paths.iter().copied(), view).collect();

        // Single fused pass: find x_f (lowest RTT, eligible at all) and x_s
        // (lowest RTT among ready). Track their per-path k from the slice.
        let mut x_f: Option<(PathId, Duration, u64)> = None;
        let mut x_s: Option<(PathId, Duration, u64)> = None;
        for (id, k) in &after_status {
            let rtt = view.rtt(*id).get();
            if x_f.map_or(true, |(_, r, _)| rtt < r) {
                x_f = Some((*id, rtt, *k));
            }
            if is_ready(view, *id) && x_s.map_or(true, |(_, r, _)| rtt < r) {
                x_s = Some((*id, rtt, *k));
            }
        }

        match (x_f, x_s) {
            (Some((f_id, _, _)), Some((s_id, _, _))) if f_id == s_id => {
                self.waiting = false;
                SchedulerDecision::Send(s_id)
            }
            (Some((f_id, rtt_f, k_f)), Some((s_id, rtt_s, k_s))) => {
                let rtt_var_f = view.rtt(f_id).var();
                let rtt_var_s = view.rtt(s_id).var();
                let cwnd_f = view.cwnd(f_id).max(1) as f64;
                let cwnd_s = view.cwnd(s_id).max(1) as f64;
                let rtt_f_s = rtt_f.as_secs_f64();
                let rtt_s_s = rtt_s.as_secs_f64();
                let delta = rtt_var_f.max(rtt_var_s).as_secs_f64();
                let waiting_int = if self.waiting { 1.0 } else { 0.0 };
                let k_f_f = k_f as f64;
                let k_s_f = k_s as f64;

                // Inequality 1: (1 + k_f/cwnd_f) * rtt_f < (1 + beta*waiting) * (rtt_s + delta)
                let lhs = (1.0 + k_f_f / cwnd_f) * rtt_f_s;
                let rhs = (1.0 + self.beta * waiting_int) * (rtt_s_s + delta);

                if lhs < rhs {
                    // Inequality 2: (k_s/cwnd_s) * rtt_s >= 2*rtt_f + delta
                    let lhs2 = (k_s_f / cwnd_s) * rtt_s_s;
                    let rhs2 = 2.0 * rtt_f_s + delta;
                    if lhs2 >= rhs2 {
                        self.waiting = true;
                        return SchedulerDecision::Wait(ctx.now + rtt_f);
                    }
                }
                self.waiting = false;
                SchedulerDecision::Send(s_id)
            }
            (Some((f_id, rtt_f, _)), None) => {
                // x_f exists but isn't ready — wait for it.
                self.waiting = true;
                SchedulerDecision::Wait(ctx.now + rtt_f)
            }
            _ => SchedulerDecision::Idle,
        }
    }

    fn clone_box(&self) -> Box<dyn MultipathScheduler> {
        Box::new(EcfScheduler {
            beta: self.beta,
            waiting: self.waiting,
        })
    }
}

#[derive(Debug)]
pub struct EcfSchedulerConfig {
    pub beta: f64,
}

impl Default for EcfSchedulerConfig {
    fn default() -> Self {
        Self { beta: 0.25 }
    }
}

impl MultipathSchedulerFactory for EcfSchedulerConfig {
    fn build(self: Arc<Self>) -> Box<dyn MultipathScheduler> {
        Box::new(EcfScheduler::new(self.beta))
    }
}

// ----- Legacy bridge -----

impl PacketScheduler for EcfScheduler {
    fn schedule(&mut self, paths: &[SchedulerPathInfo]) -> Option<PathId> {
        // Preserve today's behaviour exactly; new algorithm runs via MultipathScheduler.
        let x_f = paths.iter().min_by_key(|p| p.rtt.get())?;
        let x_s = paths
            .iter()
            .filter(|p| p.is_ready)
            .min_by_key(|p| p.rtt.get())?;
        if x_f.path_id == x_s.path_id {
            self.waiting = false;
            return Some(x_f.path_id);
        }
        // Old approximation: k = x_s.data for both inequalities. Kept for the legacy
        // bridge only; new MultipathScheduler::select uses per-path k.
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

// ----- Tests -----

#[cfg(test)]
mod tests {
    use std::time::Instant;
    use super::*;
    use crate::scheduler::test_helpers::{StubPath, StubView};

    #[test]
    fn sends_on_x_f_when_both_ready() {
        // Path 1 fastest and ready; Path 2 slower and ready. Should pick 1.
        let view = StubView {
            paths: vec![
                StubPath::new(1, 30, 100_000, 1200),
                StubPath::new(2, 100, 100_000, 1200),
            ],
        };
        let candidates = [(PathId(1), 8000u64), (PathId(2), 8000)];
        let mut s = EcfScheduler::new(0.25);
        let SchedulerDecision::Send(p) = s.select(SelectContext {
            now: Instant::now(),
            intent: TransmitIntent::AnyData { paths: &candidates },
            paths: &view,
        }) else { panic!() };
        assert_eq!(p, PathId(1));
    }

    #[test]
    fn waits_for_fast_path_when_slow_would_take_long() {
        // x_f congested (no headroom), small cwnd_s, big k → time on x_s is large.
        // Expected: Wait.
        let mut view = StubView {
            paths: vec![
                StubPath::new(1, 20, 1200, 1200),   // small cwnd, ready
                StubPath::new(2, 200, 1200, 1200),  // slow path
            ],
        };
        view.paths[0].in_flight = 1200; // x_f congested
        let candidates = [(PathId(1), 100_000u64), (PathId(2), 100_000)];
        let mut s = EcfScheduler::new(0.25);
        let decision = s.select(SelectContext {
            now: Instant::now(),
            intent: TransmitIntent::AnyData { paths: &candidates },
            paths: &view,
        });
        assert!(matches!(decision, SchedulerDecision::Wait(_)));
        assert!(s.waiting);
    }

    #[test]
    fn uses_x_s_when_k_is_small() {
        // Small k → inequality 2 (k/cwnd_s * rtt_s >= 2*rtt_f + delta) fails →
        // no wait, send on x_s.
        let mut view = StubView {
            paths: vec![
                StubPath::new(1, 20, 50_000, 1200),
                StubPath::new(2, 60, 50_000, 1200),
            ],
        };
        view.paths[0].in_flight = 50_000; // x_f congested
        let candidates = [(PathId(1), 200u64), (PathId(2), 200)];
        let mut s = EcfScheduler::new(0.25);
        let decision = s.select(SelectContext {
            now: Instant::now(),
            intent: TransmitIntent::AnyData { paths: &candidates },
            paths: &view,
        });
        assert!(matches!(decision, SchedulerDecision::Send(PathId(2))));
        assert!(!s.waiting);
    }
}
```

- [ ] **Step 2: Test + check + commit**

```bash
cargo test -p quinn-proto ecf
cargo check -p quinn-proto
git add quinn-proto/src/scheduler/ecf.rs
git commit -m "feat(scheduler): rework EcfScheduler per Lim et al. (CoNEXT 2017)

New MultipathScheduler::select implements Algorithm 1 with per-path k drawn
from the AnyData slice — both x_f and x_s are constrained to the slice so
the algorithm respects MPQUIC stream-to-path pinning. Single fused pass
over the slice tracks (x_f, rtt_f, k_f) and (x_s, rtt_s, k_s). Includes
hysteresis-aware inequality 1, strict inequality 2, and the no-candidate-
ready-but-x_f-exists Wait branch. Three unit tests cover the main decision
branches. The legacy PacketScheduler impl is retained as a bridge until
Task 19 cleanup, preserving today's observable behaviour for callers still
on the old trait."
```

---

## Task 11: Cut over `TransportConfig` and `Connection.packet_scheduler` field types

After Tasks 5-10, every scheduler implements both traits. Now switch the storage layer to `MultipathScheduler` and
update the call site. This task is larger than the per-scheduler ports; it must be done atomically because the field
type and call site move together.

**Files:**

- Modify: `quinn-proto/src/config/transport.rs`
- Modify: `quinn-proto/src/connection/mod.rs`
- Modify: `quinn-proto/src/connection/transmit/mod.rs`

- [ ] **Step 1: TransportConfig — switch the field type**

In `quinn-proto/src/config/transport.rs` find the `packet_scheduler` field (currently around line 62):

```rust
// Before:
pub(crate) packet_scheduler:
    Option<Arc<dyn scheduler::PacketSchedulerFactory + Send + Sync>>,

// After:
pub(crate) packet_scheduler:
    Option<Arc<dyn scheduler::MultipathSchedulerFactory + Send + Sync>>,
```

Find the builder method (around line 388):

```rust
// Before:
pub fn packet_scheduler(
    &mut self,
    factory: Arc<dyn scheduler::PacketSchedulerFactory + Send + Sync>,
) -> &mut Self {

// After:
pub fn packet_scheduler(
    &mut self,
    factory: Arc<dyn scheduler::MultipathSchedulerFactory + Send + Sync>,
) -> &mut Self {
```

- [ ] **Step 2: Connection — switch the field type**

In `quinn-proto/src/connection/mod.rs` find `packet_scheduler` (around line 236):

```rust
// Before:
packet_scheduler: Option<Box<dyn PacketScheduler>>,

// After:
packet_scheduler: Option<Box<dyn MultipathScheduler>>,
```

Update the import (line 27):

```rust
// Before:
scheduler::PacketScheduler,

// After:
scheduler::MultipathScheduler,
```

The factory.build() call site in `handle_peer_params` (around line 4078) compiles unchanged because each
`XxxSchedulerConfig` implements both factory traits — only the trait being resolved against changes.

- [ ] **Step 3: Replace `schedule_path` and `priority_path` with `pick_path` in transmit/mod.rs**

In `quinn-proto/src/connection/transmit/mod.rs`, delete the current `priority_path` and `schedule_path` methods (the
latter around lines 134-206). Add the following `pick_path`:

```rust
use smallvec::SmallVec;
use crate::connection::path_view::ConnectionPathView;
use crate::scheduler::{SchedulerDecision, SelectContext, TransmitIntent};

impl PacketBuilderImpl<'_> {
    #[hotpath::measure]
    fn pick_path(&mut self) -> Option<PathId> {
        let now = self.now;
        let has_control = !self.conn.spaces[Epoch::Data]
            .pending
            .is_empty(&self.conn.streams);
        let mut candidates: SmallVec<[(PathId, u64); 8]> = SmallVec::new();

        // Pass 1: combined eligibility filter + priority bypass + per-path bytes.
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
                return Some(path_id); // priority bypass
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

        // Pass 2: hand the live view to the scheduler. Split-borrow.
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
}
```

(Adjust the `impl PacketBuilderImpl` block name to match the actual existing type in the file.)

Find any callers of `self.schedule_path()` and rename to `self.pick_path()`.

- [ ] **Step 4: Verify compilation**

Run: `cargo check -p quinn-proto` Expected: success. If there are field-access errors (e.g., the destructure pattern
doesn't match the real `Connection` struct), adjust by listing exactly the fields needed; the rest go in `..`.

- [ ] **Step 5: Run the full test suite**

Run: `cargo test -p quinn-proto` Expected: all tests pass. Existing multipath tests exercise the new code path.

- [ ] **Step 6: Commit**

```bash
git add quinn-proto/src/config/transport.rs quinn-proto/src/connection/mod.rs quinn-proto/src/connection/transmit/mod.rs
git commit -m "feat(scheduler): cut over Connection and transmit to MultipathScheduler

TransportConfig::packet_scheduler now holds Arc<dyn MultipathSchedulerFactory>;
Connection::packet_scheduler is Box<dyn MultipathScheduler>. Replaces the
separate priority_path and schedule_path methods in transmit/mod.rs with a
single fused pick_path: one iteration handles priority bypass (challenges,
path responses, pending ACKs) and collects (PathId, pending_bytes) for paths
with queued data, then a ConnectionPathView is built on the stack and passed
to scheduler.select(). All six scheduler impls continue to also implement
the legacy PacketScheduler trait so other call sites and tests keep building
until Task 19 removes the bridge."
```

---

## Task 12: Wire `on_path_added`

**Files:**

- Modify: `quinn-proto/src/connection/mod.rs` (or wherever new paths are inserted into `self.paths`)

- [ ] **Step 1: Locate path insertion**

Run: `grep -n "paths.insert\|open_path\|accept_path" quinn-proto/src/connection/mod.rs` Identify every place where a new
`PathData` enters `self.paths` for the first time. Most likely candidates: connection construction (initial path),
`open_path` (locally-initiated), and the server-side accept path.

- [ ] **Step 2: Fire the hook after each insertion**

For each call site, after the path has been inserted, add:

```rust
if let Some(scheduler) = self.packet_scheduler.as_mut() {
    scheduler.on_path_added(path_id);
}
```

Place the call after the insertion so the scheduler sees the path only after
`paths.get(path_id).and_then(|p| p.data.active())` would succeed.

Also: after the scheduler is built in `handle_peer_params` (around line 4078), iterate existing paths and seed:

```rust
if let Some(ref factory) = self.config.packet_scheduler {
    self.packet_scheduler = Some(factory.clone().build());
    if let Some(scheduler) = self.packet_scheduler.as_mut() {
        for (id, _) in self.paths.iter() {
            scheduler.on_path_added(id);
        }
    }
}
```

- [ ] **Step 3: Verify**

Run: `cargo test -p quinn-proto` Expected: all tests pass.

- [ ] **Step 4: Commit**

```bash
git add quinn-proto/src/connection/mod.rs
git commit -m "feat(scheduler): wire on_path_added at path-open and scheduler-build sites

Notifies the scheduler whenever a new path enters the connection's PathMap,
plus a one-time seed pass for any pre-existing paths at the moment the
scheduler is built (post handshake). Default impl is a no-op so the six
existing scheduler ports are unaffected; the hook exists for future
stateful schedulers (BLEST/STMS) that need to allocate per-path state."
```

---

## Task 13: Wire `on_path_abandoned`

**Files:**

- Modify: `quinn-proto/src/connection/mod.rs` (or wherever `abandoned_paths.insert` is called)

- [ ] **Step 1: Locate path abandonment**

Run: `grep -n "abandoned_paths.insert" quinn-proto/src/connection/*.rs`

- [ ] **Step 2: Fire the hook**

After each `self.abandoned_paths.insert(path_id);`, add:

```rust
if let Some(scheduler) = self.packet_scheduler.as_mut() {
    scheduler.on_path_abandoned(path_id);
}
```

- [ ] **Step 3: Verify**

Run: `cargo test -p quinn-proto`

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "feat(scheduler): wire on_path_abandoned at path-abandon sites

Notifies the scheduler when a path is added to abandoned_paths. Default
impl is a no-op."
```

---

## Task 14: Wire `on_sent`

**Files:**

- Modify: `quinn-proto/src/connection/transmit/mod.rs`

- [ ] **Step 1: Locate the existing Controller::on_sent call**

Run: `grep -n "congestion.on_sent\|\.on_sent(" quinn-proto/src/connection/transmit/mod.rs`

- [ ] **Step 2: Fire the scheduler hook alongside**

After the existing `path.congestion.on_sent(...)` call, add:

```rust
if let Some(scheduler) = self.conn.packet_scheduler.as_mut() {
    scheduler.on_sent(path_id, now, bytes as u64, packet_number);
}
```

(Use the same `now`, `bytes`, and `packet_number` values passed to the controller.)

- [ ] **Step 3: Verify**

Run: `cargo test -p quinn-proto`

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "feat(scheduler): wire on_sent alongside Controller::on_sent

Default impl is a no-op; the hook exists for future stateful schedulers
to record per-packet sends."
```

---

## Task 15: Wire `on_ack`

**Files:**

- Modify: `quinn-proto/src/connection/mod.rs` (or wherever `Controller::on_ack` is invoked)

- [ ] **Step 1: Locate the Controller::on_ack call**

Run: `grep -n "congestion.on_ack\|\.on_ack(" quinn-proto/src/connection/mod.rs`

- [ ] **Step 2: Fire the scheduler hook alongside**

After the `path.congestion.on_ack(now, sent, bytes, app_limited, &path.rtt)` call (or its v2 variant), add:

```rust
if let Some(scheduler) = self.packet_scheduler.as_mut() {
    scheduler.on_ack(path_id, now, sent, bytes, app_limited, &path.rtt);
}
```

Note: borrow-check may require restructuring (the scheduler call captures `&mut self.packet_scheduler` while `&path.rtt`
is borrowed from `self.paths`). If so, use the split-borrow pattern from Task 11:

```rust
let Connection { packet_scheduler, paths, .. } = &mut *self;
let path = paths.get(path_id).unwrap().data.active().unwrap();
if let Some(s) = packet_scheduler.as_mut() {
    s.on_ack(path_id, now, sent, bytes, app_limited, &path.rtt);
}
```

- [ ] **Step 3: Verify**

Run: `cargo test -p quinn-proto`

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "feat(scheduler): wire on_ack alongside Controller::on_ack

Default impl is a no-op."
```

---

## Task 16: Wire `on_loss`

**Files:**

- Modify: `quinn-proto/src/connection/mod.rs` (or wherever loss is recorded — `detect_lost_packets`)

- [ ] **Step 1: Locate loss reporting**

Run: `grep -n "congestion.on_congestion_event\|detect_lost_packets" quinn-proto/src/connection/mod.rs`

- [ ] **Step 2: Fire the scheduler hook alongside**

After the controller is notified of loss, add:

```rust
if let Some(scheduler) = self.packet_scheduler.as_mut() {
    scheduler.on_loss(path_id, now, lost_bytes);
}
```

Use whatever variable is bound to the aggregated lost byte count at that site.

- [ ] **Step 3: Verify**

Run: `cargo test -p quinn-proto`

- [ ] **Step 4: Commit**

```bash
git add -A
git commit -m "feat(scheduler): wire on_loss alongside Controller::on_congestion_event

Default impl is a no-op."
```

---

## Task 17: Integration test — basic per-scheduler smoke

**Files:**

- Modify: `quinn-proto/src/tests/multipath.rs` (or create a sibling `scheduler.rs` in the same module)

- [ ] **Step 1: Add a parameterised smoke test**

Add to `quinn-proto/src/tests/multipath.rs`:

```rust
#[test]
fn each_scheduler_makes_progress_on_two_paths() {
    use crate::scheduler::*;

    fn run_one(factory: Arc<dyn MultipathSchedulerFactory + Send + Sync>) {
        // Reuse the existing two-path simulated harness; set this factory
        // on the TransportConfig of both endpoints; transfer N kB; assert it arrives.
        let mut pair = simulated_two_path_pair();
        pair.set_scheduler(factory);
        pair.transfer_bytes(64 * 1024);
        assert!(pair.received_all());
    }

    run_one(Arc::new(RoundRobinSchedulerConfig));
    run_one(Arc::new(RandomSchedulerConfig::new()));
    run_one(Arc::new(MinRTTSchedulerConfig));
    run_one(Arc::new(LowerRTTSchedulerConfig));
    run_one(Arc::new(EcfSchedulerConfig::default()));
    run_one(Arc::new(PatsSchedulerConfig));
}
```

The helper functions `simulated_two_path_pair`, `set_scheduler`, `transfer_bytes`, `received_all` must mirror whatever
conventions the file's existing multipath tests already use. If those exact helpers don't exist, mirror the most similar
pattern in `tests/multipath.rs` and adapt.

- [ ] **Step 2: Run the new test**

Run: `cargo test -p quinn-proto each_scheduler_makes_progress` Expected: pass.

- [ ] **Step 3: Commit**

```bash
git add quinn-proto/src/tests/multipath.rs
git commit -m "test(scheduler): smoke test that each scheduler completes a 2-path transfer"
```

---

## Task 18: Integration test — ECF fast-path-frees scenario

**Files:**

- Modify: `quinn-proto/src/tests/multipath.rs`

- [ ] **Step 1: Add the test**

```rust
#[test]
fn ecf_uses_fast_path_when_it_frees_up() {
    use crate::scheduler::EcfSchedulerConfig;

    let mut pair = simulated_two_path_pair();
    // Path A: 20ms RTT, simulate temporary cwnd exhaustion at start.
    // Path B: 200ms RTT, plenty of cwnd.
    pair.set_path_rtt(PathId(1), Duration::from_millis(20));
    pair.set_path_rtt(PathId(2), Duration::from_millis(200));
    pair.set_path_initial_cwnd(PathId(1), 1200);   // tight on fast path
    pair.set_path_initial_cwnd(PathId(2), 100_000);

    pair.set_scheduler(Arc::new(EcfSchedulerConfig::default()));

    // Push 128 kB. Expect that after path A's window opens up, the bulk of
    // bytes flow through it. We assert the proportion is at least 60% on
    // path A despite path A being initially congested.
    pair.transfer_bytes(128 * 1024);
    let bytes_on_a = pair.bytes_sent_on(PathId(1));
    let bytes_on_b = pair.bytes_sent_on(PathId(2));
    assert!(
        bytes_on_a as f64 / (bytes_on_a + bytes_on_b) as f64 >= 0.60,
        "ECF should prefer the fast path once it's free; got A={bytes_on_a}, B={bytes_on_b}"
    );
}
```

Adjust helper names to match the actual harness in `tests/multipath.rs`.

- [ ] **Step 2: Run**

Run: `cargo test -p quinn-proto ecf_uses_fast_path` Expected: pass.

- [ ] **Step 3: Commit**

```bash
git add quinn-proto/src/tests/multipath.rs
git commit -m "test(scheduler): ECF prefers fast path once cwnd frees up

Validates the paper-rework: ECF should converge bulk traffic onto the
lower-RTT path after its initial congestion clears."
```

---

## Task 19: Cleanup — remove legacy `PacketScheduler` trait and bridge impls

**Files:**

- Modify: `quinn-proto/src/scheduler/mod.rs`
- Modify: `quinn-proto/src/scheduler/round_robin.rs`
- Modify: `quinn-proto/src/scheduler/random.rs`
- Modify: `quinn-proto/src/scheduler/min_rtt.rs`
- Modify: `quinn-proto/src/scheduler/lower_rtt.rs`
- Modify: `quinn-proto/src/scheduler/ecf.rs`
- Modify: `quinn-proto/src/scheduler/pats.rs`

- [ ] **Step 1: Remove legacy declarations from `scheduler/mod.rs`**

Delete from `quinn-proto/src/scheduler/mod.rs`:

```rust
// DELETE the entire "Legacy trait" section:
pub struct SchedulerPathInfo<'a> { … }
pub trait PacketScheduler { … }
pub trait PacketSchedulerFactory { … }
```

- [ ] **Step 2: Remove legacy bridge impls from each scheduler file**

In each of `round_robin.rs`, `random.rs`, `min_rtt.rs`, `lower_rtt.rs`, `ecf.rs`, `pats.rs`, delete:

```rust
// DELETE these two impl blocks (and their imports):
impl PacketScheduler for XxxScheduler { … }
impl PacketSchedulerFactory for XxxSchedulerConfig { … }
```

Also remove `PacketScheduler`, `PacketSchedulerFactory`, `SchedulerPathInfo` from the `use super::{…}` lines.

- [ ] **Step 3: Verify**

Run: `cargo check -p quinn-proto` Expected: success.

Run: `cargo test -p quinn-proto` Expected: all tests pass.

- [ ] **Step 4: Commit**

```bash
git add quinn-proto/src/scheduler/
git commit -m "refactor(scheduler): remove legacy PacketScheduler trait and bridge impls

With Connection, TransportConfig, transmit, and all six schedulers now on
the new MultipathScheduler trait, the legacy PacketScheduler trait, its
factory, the SchedulerPathInfo DTO, and the per-scheduler bridge impls
have no callers left. Removed."
```

---

## Self-Review Checklist

1. **Spec coverage**:
   - §4 Trait surface → Task 4 ✓
   - §5 ConnectionPathView → Tasks 3 + 4 (register) ✓
   - §6 Module layout → Task 2 (rename) ✓
   - §7 Call site → Task 11 ✓
   - §8 Per-scheduler ports → Tasks 5–10 ✓
   - §9 TransportConfig integration → Task 11 ✓
   - §10 Helpers → Task 4 ✓
   - §11 Testing → Tasks 5–10 (unit) + 17–18 (integration) ✓
   - §12 Invariants (contract assertions in `data()`) → covered by Task 3 ✓
   - §13 Migration steps → covered by tasks ✓
   - §15 / §16 — rationale sections, no implementation needed

2. **Placeholder scan**: no TBD/TODO; all code blocks contain real code; each commit message is specific.

3. **Type consistency**:
   - `PathView::iter_eligible` returns `Box<dyn Iterator<Item = PathId> + '_>` everywhere ✓
   - `SchedulerDecision::{Send, Wait, Idle}` used consistently ✓
   - `TransmitIntent::AnyData { paths: &[(PathId, u64)] }` used consistently ✓
   - `MultipathScheduler::select(&mut self, ctx: SelectContext<'_>) -> SchedulerDecision` consistent ✓
   - Helper signatures (`is_ready`, `prefer_available`) match between definition (Task 4) and uses (Tasks 5–10) ✓

4. **Scope check**: focused on the scheduler redesign. The `effective_status` visibility bump is bundled because it's a
   direct dependency of `PathView`. No unrelated refactors.

5. **Ambiguity**: implementer must check the exact field name of `Connection`'s scheduler storage (`packet_scheduler`)
   and the surrounding type name (`PacketBuilderImpl<'_>` or similar) before adapting Tasks 11–16. The plan notes this
   inline.
