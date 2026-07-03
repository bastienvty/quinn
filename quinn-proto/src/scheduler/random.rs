use super::{PacketScheduler, PacketSchedulerFactory, PathsView, ScheduleDecision};
use crate::Instant;
use rand::{Rng, SeedableRng, rngs::StdRng};
use std::sync::Arc;

/// A packet scheduler that randomly selects among available paths.
///
/// This scheduler provides load balancing across paths while introducing randomness
/// that can help avoid synchronized behavior patterns.
#[derive(Debug)]
pub struct RandomScheduler {
    rng: StdRng,
}

impl RandomScheduler {
    /// Create a new RandomScheduler with a specific seed for reproducible behavior
    pub fn new(seed: u64) -> Self {
        Self {
            rng: StdRng::seed_from_u64(seed),
        }
    }

    /// Create a new RandomScheduler using entropy for the seed
    pub fn from_entropy() -> Self {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        // Generate a seed from current time and some entropy
        let mut hasher = DefaultHasher::new();
        std::time::SystemTime::now().hash(&mut hasher);
        std::thread::current().id().hash(&mut hasher);
        let seed = hasher.finish();

        Self {
            rng: StdRng::seed_from_u64(seed),
        }
    }
}

impl PacketScheduler for RandomScheduler {
    fn schedule(&mut self, view: &PathsView<'_>, now: Instant) -> ScheduleDecision {
        let ready: Vec<_> = view
            .iter()
            .filter(|p| p.is_sendable(now))
            .map(|p| p.path_id())
            .collect();
        if ready.is_empty() {
            return ScheduleDecision::NoPath;
        }
        let index = self.rng.random_range(0..ready.len());
        ScheduleDecision::Use(ready[index])
    }
}

/// Factory for creating RandomScheduler instances
#[derive(Debug)]
pub struct RandomSchedulerConfig {
    seed: Option<u64>,
}

impl RandomSchedulerConfig {
    /// Create a new factory that will generate schedulers with entropy-based seeds
    pub fn new() -> Self {
        Self { seed: None }
    }

    /// Create a new factory that will generate schedulers with a specific seed
    pub fn with_seed(seed: u64) -> Self {
        Self { seed: Some(seed) }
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
