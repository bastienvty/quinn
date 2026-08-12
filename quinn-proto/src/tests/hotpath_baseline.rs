//! Hotpath profiling workloads
//!
//! Not part of the test
//! suite: every test is `#[ignore]`d and the module only builds with the `hotpath`
//! feature. The profiler is process-global, so run one test per process:
//!
//! ```sh
//! HOTPATH_OUTPUT_PATH=bulk.json cargo test -p quinn-proto --release --features hotpath \
//!     hotpath_bulk_two_path -- --ignored --nocapture
//! ```
//!
//! No `subscribe()` here: the TRACE-level test subscriber would dominate the profile.

use std::sync::Arc;
use std::time::Duration;

use super::*;
use crate::scheduler::RoundRobinSchedulerConfig;

/// Total stream payload for the bulk workload
const BULK_TRANSFER: usize = 8 * 1024 * 1024;
/// Total stream payload for the lossy workload (loss recovery makes steps expensive)
const LOSSY_TRANSFER: usize = 2 * 1024 * 1024;
const CHUNK: usize = 16 * 1024;
/// Flow-control windows large enough that the transfer is never window-bound
const WINDOW: u64 = 64 * 1024 * 1024;

/// Connected multipath pair with a round-robin scheduler and one extra path allowed
///
/// Round-robin (not min-RTT) so both paths genuinely carry payload: the per-datagram
/// path alternation is exactly the access pattern the split targets.
fn profiling_pair() -> (Pair, ConnectionHandle, ConnectionHandle) {
    let scheduler = Arc::new(RoundRobinSchedulerConfig);
    let transport = || TransportConfig {
        max_additional_paths: Some(PathId(1)),
        packet_scheduler: Some(scheduler.clone()),
        send_window: WINDOW,
        receive_window: VarInt::from_u32(WINDOW as u32),
        stream_receive_window: VarInt::from_u32(WINDOW as u32),
        // Rng-driven packet-number skips shift loss recovery run to run, which
        // makes the lossy workload's call counts drift; pin them for stable profiles
        deterministic_packet_numbers: true,
        ..TransportConfig::default()
    };
    let server_cfg = Arc::new(ServerConfig {
        transport: Arc::new(transport()),
        ..server_config()
    });
    let server = Endpoint::new(Default::default(), Some(server_cfg), true, None);
    let client = Endpoint::new(Default::default(), None, true, None);
    let mut pair = Pair::new_from_endpoint(client, server);
    let client_cfg = ClientConfig {
        transport: Arc::new(transport()),
        ..client_config()
    };
    let (client_ch, server_ch) = pair.connect_with(client_cfg);
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}
    (pair, client_ch, server_ch)
}

/// Opens the second path and settles the pair so the transfer starts two-path
fn open_second_path(pair: &mut Pair, client_ch: ConnectionHandle, server_ch: ConnectionHandle) {
    let now = pair.time;
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    pair.client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}
}

/// Profiler guard with defaults suitable for baseline capture
///
/// `HOTPATH_OUTPUT_PATH` and `HOTPATH_OUTPUT_FORMAT` override path and format at runtime.
fn profile_guard(name: &'static str) -> hotpath::HotpathGuard {
    hotpath::HotpathGuardBuilder::new(name)
        .percentiles(&[50, 95, 99])
        .with_functions_limit(0)
        .format(hotpath::Format::JsonPretty)
        .build()
}

/// Reads every available chunk on the server side, returning the bytes drained
fn drain_server(pair: &mut Pair, server_ch: ConnectionHandle, s: StreamId) -> usize {
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = match recv.read(true) {
        Ok(chunks) => chunks,
        Err(_) => return 0,
    };
    let mut drained = 0;
    loop {
        match chunks.next(usize::MAX) {
            Ok(Some(chunk)) => drained += chunk.bytes.len(),
            Ok(None) => break,
            Err(ReadError::Blocked) => break,
            Err(e) => panic!("read error while draining: {e}"),
        }
    }
    let _ = chunks.finalize();
    drained
}

/// Writes as much of `payload` as the stream accepts, returning the bytes taken
fn write_available(
    pair: &mut Pair,
    client_ch: ConnectionHandle,
    s: StreamId,
    remaining: usize,
) -> usize {
    let mut written = 0;
    while written < remaining {
        let len = CHUNK.min(remaining - written);
        match pair.client_send(client_ch, s).write(&[0xAB; CHUNK][..len]) {
            Ok(n) => written += n,
            Err(WriteError::Blocked) => break,
            Err(e) => panic!("write error: {e}"),
        }
    }
    written
}

/// Bulk two-path transfer: the established transmit hot path (spec 12, stages 2 and 5)
#[test]
#[ignore = "profiling workload, run manually with --features hotpath"]
fn hotpath_bulk_two_path() {
    let (mut pair, client_ch, server_ch) = profiling_pair();
    open_second_path(&mut pair, client_ch, server_ch);

    let _guard = profile_guard("bulk_two_path");

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let mut sent = 0;
    let mut received = 0;
    let mut accepted = false;
    while received < BULK_TRANSFER {
        sent += write_available(&mut pair, client_ch, s, BULK_TRANSFER - sent);
        pair.drive();
        if !accepted {
            assert_eq!(pair.server_streams(server_ch).accept(Dir::Uni), Some(s));
            accepted = true;
        }
        received += drain_server(&mut pair, server_ch, s);
    }
    pair.client_send(client_ch, s).finish().unwrap();
    pair.drive();
    assert_eq!(received, BULK_TRANSFER);

    // The workload is only meaningful if both paths carried payload
    for path_id in [PathId(0), PathId(1)] {
        let stream_frames = pair
            .client_conn_mut(client_ch)
            .path(path_id)
            .unwrap()
            .stats()
            .frame_tx
            .stream;
        assert!(
            stream_frames > 100,
            "path {path_id:?} carried only {stream_frames} STREAM frames"
        );
    }
}

/// Lossy/reordered-ACK two-path transfer: the receive-side hot path (spec 12, stage 3)
///
/// Periodically drops whole flights in each direction. Dropping client-to-server data
/// makes the server emit gappy ACK ranges; dropping server-to-client flights loses ACKs
/// so later ones supersede them, and forces PTO and `detect_lost_packets` work.
#[test]
#[ignore = "profiling workload, run manually with --features hotpath"]
fn hotpath_lossy_reordered_acks() {
    let (mut pair, client_ch, server_ch) = profiling_pair();
    open_second_path(&mut pair, client_ch, server_ch);
    pair.latency = Duration::from_millis(10);

    let _guard = profile_guard("lossy_reordered_acks");

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let mut sent = 0;
    let mut received = 0;
    let mut accepted = false;
    let mut step = 0u64;
    while received < LOSSY_TRANSFER {
        sent += write_available(&mut pair, client_ch, s, LOSSY_TRANSFER - sent);
        // A bounded burst of steps with a deterministic drop pattern, then drain
        for _ in 0..32 {
            step += 1;
            let more = match step % 11 {
                3 => pair.blackhole_step(true, false),
                7 => pair.blackhole_step(false, true),
                _ => pair.step(),
            };
            if !more {
                break;
            }
        }
        if !accepted {
            assert_eq!(pair.server_streams(server_ch).accept(Dir::Uni), Some(s));
            accepted = true;
        }
        received += drain_server(&mut pair, server_ch, s);
        assert!(
            step < 1_000_000,
            "transfer stalled: {received}/{LOSSY_TRANSFER} bytes after {step} steps"
        );
    }
    pair.client_send(client_ch, s).finish().unwrap();
    pair.drive();
    assert_eq!(received, LOSSY_TRANSFER);

    // Loss must actually have happened for the workload to mean anything
    let lost: u64 = [PathId(0), PathId(1)]
        .into_iter()
        .map(|id| {
            pair.client_conn_mut(client_ch)
                .path(id)
                .unwrap()
                .stats()
                .lost_packets
        })
        .sum();
    assert!(lost > 50, "only {lost} packets lost; drop pattern too weak");
}
