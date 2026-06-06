//! The packet scheduler — multipath placement policy.
//!
//! Unlike the old narrow "pick one path from a pre-filtered ready list" trait, this scheduler
//! *weights* the full candidate set so the coordinator can split one send round's budget across
//! several paths (the source of bandwidth aggregation) and so research schedulers (ECF/PATS) can
//! see not-ready/backup paths to decide whether to wait. It is pure placement policy: liveness
//! obligations (ACKs, probes, challenges) are handled by the coordinator outside the scheduler, so
//! a scheduler can never starve recovery traffic.

use std::fmt::Debug;
use std::sync::Arc;

use crate::Duration;
use crate::conn::paths::PathId;

/// Read-only per-path state handed to the scheduler each round.
///
/// Carries enough for both trivial schedulers (min-RTT, round-robin) and rate/queue-aware ones
/// (ECF/PATS): congestion window, in-flight, RTT, pacing headroom, an accurate per-path backlog,
/// and whether the path is currently a backup tier.
#[derive(Clone, Copy, Debug)]
pub struct SchedulerPathInfo {
    pub path_id: PathId,
    pub rtt: RttView,
    pub cwnd: u64,
    pub in_flight: u64,
    pub mtu: u64,
    /// Bytes the pacer will release before the round horizon (0 if pacing-blocked now).
    pub pacing_budget: u64,
    /// Per-path backlog (bytes pending for this path).
    pub backlog: u64,
    /// Effective Available/Backup tier for this side.
    pub is_backup: bool,
    /// `cwnd > in_flight + mtu` and not in a loss-induced hold.
    pub is_ready: bool,
}

/// Minimal RTT view exposed to schedulers (avoids leaking the full estimator).
#[derive(Clone, Copy, Debug)]
pub struct RttView {
    pub smoothed: Duration,
    pub min: Duration,
}

/// Relative send weight assigned to a path for one round. The coordinator splits the connection
/// send budget across paths in proportion to these weights, each capped by the path's own byte
/// budget. Weight 0 excludes the path from *data* placement (it may still emit obligations).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PathWeight(pub u32);

/// Multipath packet scheduler.
pub trait PacketScheduler: Send + Sync + Debug {
    /// Assign a relative weight to each candidate path for this round.
    ///
    /// `paths[i]` corresponds to `out[i]`. Returning all-zero weights means "send no *data* this
    /// round" (obligations still flow); the coordinator does NOT override this with a fallback
    /// path. Implementations may use any per-path signal in [`SchedulerPathInfo`].
    fn weigh(&mut self, paths: &[SchedulerPathInfo], out: &mut [PathWeight]);
}

/// Builds a fresh, per-connection scheduler instance (so schedulers may hold private cursor /
/// hysteresis state without locking).
pub trait PacketSchedulerFactory: Send + Sync + Debug {
    fn build(&self) -> Box<dyn PacketScheduler>;
}

/// All weight on the lowest-smoothed-RTT ready path; the simplest aggregation-free default.
#[derive(Debug, Default)]
pub struct MinRtt;

impl PacketScheduler for MinRtt {
    fn weigh(&mut self, paths: &[SchedulerPathInfo], out: &mut [PathWeight]) {
        out.iter_mut().for_each(|w| *w = PathWeight(0));
        let best = paths
            .iter()
            .enumerate()
            .filter(|(_, p)| p.is_ready)
            .min_by_key(|(_, p)| p.rtt.smoothed);
        if let Some((i, _)) = best {
            out[i] = PathWeight(1);
        }
    }
}

/// Proportional fill across all ready paths by available window — the simplest scheduler that
/// actually aggregates. (Placeholder default; real cwnd/rate-proportional policy lands with the
/// coordinator.)
#[derive(Debug, Default)]
pub struct ProportionalFill;

impl PacketScheduler for ProportionalFill {
    fn weigh(&mut self, paths: &[SchedulerPathInfo], out: &mut [PathWeight]) {
        for (p, w) in paths.iter().zip(out.iter_mut()) {
            // Weight by spare congestion window; 0 if not ready.
            let spare = p.cwnd.saturating_sub(p.in_flight);
            *w = PathWeight(if p.is_ready { (spare / p.mtu.max(1)).min(u32::MAX as u64) as u32 } else { 0 });
        }
    }
}

#[derive(Debug, Default)]
pub struct MinRttFactory;
impl PacketSchedulerFactory for MinRttFactory {
    fn build(&self) -> Box<dyn PacketScheduler> {
        Box::new(MinRtt)
    }
}

/// Convenience: wrap any default-constructible scheduler as a factory.
pub fn factory<S>() -> Arc<dyn PacketSchedulerFactory>
where
    S: PacketScheduler + Default + 'static,
{
    #[derive(Debug)]
    struct F<S>(std::marker::PhantomData<S>);
    impl<S: PacketScheduler + Default + 'static> PacketSchedulerFactory for F<S> {
        fn build(&self) -> Box<dyn PacketScheduler> {
            Box::new(S::default())
        }
    }
    Arc::new(F::<S>(std::marker::PhantomData))
}
