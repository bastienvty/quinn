// cargo bench --bench timer -p quinn-proto --features bench

use std::time::{Duration, Instant};

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use quinn_proto::bench;

fn bench_peek(c: &mut Criterion) {
    let base = Instant::now() + Duration::from_secs(100);

    let mut group = c.benchmark_group("timer_peek");
    for num_paths in [1, 2, 4, 8, 16] {
        let table = bench::populated_timer_table(base.into(), num_paths);
        group.bench_with_input(
            BenchmarkId::from_parameter(format!("{num_paths}_paths")),
            &table,
            |b, table| {
                b.iter(|| bench::peek(table));
            },
        );
    }
    group.finish();
}

fn bench_set(c: &mut Criterion) {
    let base = Instant::now() + Duration::from_secs(100);

    let mut group = c.benchmark_group("timer_set");
    for num_paths in [1, 4, 16] {
        let table = bench::populated_timer_table(base.into(), num_paths);
        group.bench_with_input(
            BenchmarkId::from_parameter(format!("{num_paths}_paths")),
            &table,
            |b, table| {
                b.iter_batched(
                    || table.clone(),
                    |mut t| {
                        bench::set(&mut t, 0, 0, (base + Duration::from_millis(5)).into());
                    },
                    criterion::BatchSize::SmallInput,
                );
            },
        );
    }
    group.finish();
}

fn bench_expire_before(c: &mut Criterion) {
    let base = Instant::now() + Duration::from_secs(100);

    let mut group = c.benchmark_group("timer_expire_before");
    for num_paths in [1, 4, 16] {
        let table = bench::populated_timer_table(base.into(), num_paths);
        group.bench_with_input(
            BenchmarkId::from_parameter(format!("{num_paths}_paths")),
            &table,
            |b, table| {
                b.iter_batched(
                    || table.clone(),
                    |mut t| bench::expire_before(&mut t, (base + Duration::from_secs(200)).into()),
                    criterion::BatchSize::SmallInput,
                );
            },
        );
    }
    group.finish();
}

criterion_group!(benches, bench_peek, bench_set, bench_expire_before);
criterion_main!(benches);
