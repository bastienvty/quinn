//! Tests specifically for Multipath QUIC

use crate::cid_queue::CidQueue;
use crate::scheduler::{MinRTTSchedulerConfig, RoundRobinSchedulerConfig};
use crate::{Event, PathError, PathEvent};

use super::*;

const MAX_ADD_PATHS: u32 = 2;

/// Returns a connected client-server pair with multipath enabled
fn multipath_pair(
    client_max_add_paths: u32,
    server_max_add_paths: u32,
) -> (Pair, ConnectionHandle, ConnectionHandle) {
    let server_cfg = Arc::new(ServerConfig {
        transport: Arc::new(TransportConfig {
            max_additional_paths: Some(server_max_add_paths),
            packet_scheduler: Some(Arc::new(MinRTTSchedulerConfig)),
            ..TransportConfig::default()
        }),
        ..server_config()
    });
    let server = Endpoint::new(Default::default(), Some(server_cfg), true, None);
    let client = Endpoint::new(Default::default(), None, true, None);

    let mut pair = Pair::new_from_endpoint(client, server);
    let client_cfg = ClientConfig {
        transport: Arc::new(TransportConfig {
            max_additional_paths: Some(client_max_add_paths),
            packet_scheduler: Some(Arc::new(MinRTTSchedulerConfig)),
            ..TransportConfig::default()
        }),
        ..client_config()
    };
    let (client_ch, server_ch) = pair.connect_with(client_cfg);
    pair.drive();
    info!("connected");

    let client_conn = pair.client_conn_mut(client_ch);
    let neg = client_conn.negotiated_max_path_id().unwrap();
    for _ in 1..=neg.0 {
        assert_matches!(
            client_conn.poll().unwrap(),
            Event::Path(PathEvent::Issued { id: _ })
        );
    }
    assert!(client_conn.poll().is_none());

    let server_conn = pair.server_conn_mut(server_ch);
    let neg = server_conn.negotiated_max_path_id().unwrap();
    for _ in 1..=neg.0 {
        assert_matches!(
            server_conn.poll().unwrap(),
            Event::Path(PathEvent::Issued { id: _ })
        );
    }
    assert!(server_conn.poll().is_none());

    (pair, client_ch, server_ch)
}

#[test]
fn zero_length_cids() {
    let _guard = subscribe();
    let multipath_transport_cfg = Arc::new(TransportConfig {
        max_additional_paths: Some(MAX_ADD_PATHS),
        ..TransportConfig::default()
    });
    let server_cfg = Arc::new(ServerConfig {
        transport: multipath_transport_cfg.clone(),
        ..server_config()
    });
    let server = Endpoint::new(Default::default(), Some(server_cfg), true, None);

    struct ZeroLenCidGenerator;

    impl ConnectionIdGenerator for ZeroLenCidGenerator {
        fn generate_cid(&mut self) -> ConnectionId {
            ConnectionId::new(&[])
        }

        fn cid_len(&self) -> usize {
            0
        }

        fn cid_lifetime(&self) -> Option<std::time::Duration> {
            None
        }
    }

    let mut ep_config = EndpointConfig::default();
    ep_config.cid_generator(|| Box::new(ZeroLenCidGenerator));
    let client = Endpoint::new(Arc::new(ep_config), None, true, None);

    let mut pair = Pair::new_from_endpoint(client, server);
    let client_cfg = ClientConfig {
        transport: multipath_transport_cfg,
        ..client_config()
    };
    pair.begin_connect(client_cfg);
    pair.drive();
    let accept_err = pair
        .server
        .accepted
        .take()
        .expect("server didn't try connecting")
        .expect_err("server did not raise error for connection");
    match accept_err {
        crate::ConnectionError::TransportError(error) => {
            assert_eq!(error.code, crate::TransportErrorCode::PROTOCOL_VIOLATION);
        }
        _ => panic!("Not a TransportError"),
    }
}

#[test]
fn path_acks() {
    let _guard = subscribe();
    let (mut pair, client_ch, _) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_conn = pair.client_conn_mut(client_ch);
    assert!(client_conn.stats().frame_rx.path_acks > 0);
    assert!(client_conn.stats().frame_tx.path_acks > 0);
}

#[test]
fn path_status() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_conn = pair.client_conn_mut(client_ch);
    let mut prev_status = client_conn
        .set_path_status(PathId::INITIAL, PathStatusType::Backup)
        .unwrap();
    assert_eq!(prev_status, PathStatusType::Available);
    assert!(client_conn.remote_path_status(PathId::INITIAL).is_none());

    pair.drive();

    let server_conn = pair.server_conn_mut(server_ch);
    assert_matches!(
        server_conn.poll().unwrap(),
        Event::Path(PathEvent::RemoteStatus { id, status }) if id == PathId::INITIAL && status == PathStatusType::Backup
    );
    assert!(server_conn.poll().is_none());
    assert_eq!(
        server_conn.remote_path_status(PathId::INITIAL).unwrap(),
        PathStatusType::Backup
    );
    prev_status = server_conn
        .set_path_status(PathId::INITIAL, PathStatusType::Available)
        .unwrap();
    assert_eq!(prev_status, PathStatusType::Available);

    pair.drive();

    let client_conn = pair.client_conn_mut(client_ch);
    assert_matches!(
        client_conn.poll().unwrap(),
        Event::Path(PathEvent::RemoteStatus { id, status }) if id == PathId::INITIAL && status == PathStatusType::Available
    );
    assert!(client_conn.poll().is_none());
    assert_eq!(
        client_conn.remote_path_status(PathId::INITIAL).unwrap(),
        PathStatusType::Available
    );
    prev_status = client_conn
        .set_path_status(PathId::INITIAL, PathStatusType::Available)
        .unwrap();
    assert_eq!(prev_status, PathStatusType::Backup);

    pair.drive();

    let server_conn = pair.server_conn_mut(server_ch);
    assert_matches!(
        server_conn.poll().unwrap(),
        Event::Path(PathEvent::RemoteStatus { id, status }) if id == PathId::INITIAL && status == PathStatusType::Available
    );
    assert!(server_conn.poll().is_none());

    let client_stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(client_stats.frame_tx.path_status_available, 1);
    assert_eq!(client_stats.frame_tx.path_status_backup, 1);
    assert_eq!(client_stats.frame_rx.path_status_available, 1);
    assert_eq!(client_stats.frame_rx.path_status_backup, 0);

    let server_stats = pair.server_conn_mut(server_ch).stats();
    assert_eq!(server_stats.frame_tx.path_status_available, 1);
    assert_eq!(server_stats.frame_tx.path_status_backup, 0);
    assert_eq!(server_stats.frame_rx.path_status_available, 1);
    assert_eq!(server_stats.frame_rx.path_status_backup, 1);
}

#[test]
fn max_path_id() {
    let _guard = subscribe();

    // We enable multipath but initially do not allow any paths to be opened.
    let server_cfg = Arc::new(ServerConfig {
        transport: Arc::new(TransportConfig {
            max_additional_paths: Some(0),
            packet_scheduler: Some(Arc::new(MinRTTSchedulerConfig)),
            ..TransportConfig::default()
        }),
        ..server_config()
    });
    let server = Endpoint::new(Default::default(), Some(server_cfg), true, None);
    let client = Endpoint::new(Default::default(), None, true, None);

    let mut pair = Pair::new_from_endpoint(client, server);

    // The client is allowed to create more paths immediately.
    let client_cfg = ClientConfig {
        transport: Arc::new(TransportConfig {
            max_additional_paths: Some(MAX_ADD_PATHS),
            packet_scheduler: Some(Arc::new(MinRTTSchedulerConfig)),
            ..TransportConfig::default()
        }),
        ..client_config()
    };
    let (client_ch, server_ch) = pair.connect_with(client_cfg);
    pair.drive();
    info!("connected");

    // Server should have sent 4 PATH_NEW_CONNECTION_ID frames because the first CID is emitted during handshake
    let mut server_new_cids = CidQueue::LEN as u64 - 1;
    let stats = pair.server_conn_mut(server_ch).stats();
    assert_eq!(stats.frame_tx.max_path_id, 0);
    assert_eq!(stats.frame_tx.path_new_connection_id, server_new_cids);

    // Client should have sent 5 PATH_NEW_CONNECTION_ID frames for PathId::INITIAL because of the first CID rotation
    let mut client_new_cids = CidQueue::LEN as u64;
    assert_eq!(stats.frame_rx.path_new_connection_id, client_new_cids);

    // Server increases MAX_PATH_ID
    pair.server_conn_mut(server_ch)
        .set_max_path_id(Instant::now(), MAX_ADD_PATHS);
    pair.drive();
    let stats = pair.server_conn_mut(server_ch).stats();

    // Server should have sent MAX_PATH_ID and new CIDs
    server_new_cids += (MAX_ADD_PATHS as u64) * CidQueue::LEN as u64;
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_tx.path_new_connection_id, server_new_cids);

    // Client should have sent CIDs for new paths
    client_new_cids += (MAX_ADD_PATHS as u64) * CidQueue::LEN as u64;
    assert_eq!(stats.frame_rx.path_new_connection_id, client_new_cids);

    // Client increases MAX_PATH_ID, as it is greater than server's, no new CIDs are sent
    pair.client_conn_mut(client_ch)
        .set_max_path_id(Instant::now(), MAX_ADD_PATHS + 1);
    pair.drive();
    let stats = pair.client_conn_mut(client_ch).stats();

    // Server and client should not have sent any new CIDs
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_tx.path_new_connection_id, client_new_cids);
    assert_eq!(stats.frame_rx.path_new_connection_id, server_new_cids);
}

#[test]
fn paths_blocked() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(0, 0);

    let local = pair.client.addr;
    let remote = pair.server.addr;
    assert_matches!(
        pair.client_conn_mut(client_ch)
            .open_path(local, remote, Instant::now()),
        Err(PathError::MaxPathIdReached(MaxPathIdError::Both))
    );
    pair.drive();

    // Client should have sent a PATHS_BLOCKED frame that the server ignores
    let stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(stats.frame_tx.paths_blocked, 1);
    assert_eq!(stats.frame_rx.paths_blocked, 0);

    let server_conn = pair.server_conn_mut(server_ch);
    assert_matches!(server_conn.poll().unwrap(),
        Event::Path(PathEvent::Blocked { max_path_id }) if max_path_id == PathId(0)
    );
    assert!(server_conn.poll().is_none());

    let stats = server_conn.stats();
    assert_eq!(stats.frame_tx.paths_blocked, 0);
    assert_eq!(stats.frame_rx.paths_blocked, 1);

    // Client increases MAX_PATH_ID to 1 but cannot open a path as server's max is still 0
    let client_conn = pair.client_conn_mut(client_ch);
    client_conn.set_max_path_id(Instant::now(), 1);
    assert_matches!(
        client_conn.open_path(local, remote, Instant::now()),
        Err(PathError::MaxPathIdReached(MaxPathIdError::Remote))
    );
    pair.drive();

    // Client should have sent a PATHS_BLOCKED frame that the server ignores
    // with a MAX_PATH_ID frame that does not trigger new CIDs as server's max is still 0
    let stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(stats.frame_tx.paths_blocked, 2);
    assert_eq!(stats.frame_rx.paths_blocked, 0);
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_rx.max_path_id, 0);

    let server_conn = pair.server_conn_mut(server_ch);
    assert_matches!(server_conn.poll().unwrap(),
        Event::Path(PathEvent::Blocked { max_path_id }) if max_path_id == PathId(0)
    );
    assert!(server_conn.poll().is_none());

    let stats = server_conn.stats();
    assert_eq!(stats.frame_tx.paths_blocked, 0);
    assert_eq!(stats.frame_rx.paths_blocked, 2);
    assert_eq!(stats.frame_tx.max_path_id, 0);
    assert_eq!(stats.frame_rx.max_path_id, 1);

    // Server increases MAX_PATH_ID to 2, client can now open a path but cannot open another one
    // as its max is only 1
    let now = Instant::now();
    pair.server_conn_mut(client_ch).set_max_path_id(now, 2);
    pair.drive();

    let client_conn = pair.client_conn_mut(client_ch);
    assert!(client_conn.open_path(local, remote, now).is_ok());
    assert_matches!(
        client_conn.open_path(local, remote, now),
        Err(PathError::MaxPathIdReached(MaxPathIdError::Local))
    );
    pair.drive();

    // Client should have not sent any PATHS_BLOCKED frame as the blockage comes from itself
    let stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(stats.frame_tx.paths_blocked, 2);
    assert_eq!(stats.frame_rx.paths_blocked, 0);
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_rx.max_path_id, 1);
    let stats = pair.server_conn_mut(server_ch).stats();
    assert_eq!(stats.frame_tx.paths_blocked, 0);
    assert_eq!(stats.frame_rx.paths_blocked, 2);
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_rx.max_path_id, 1);
}

#[test]
fn path_cids_blocked() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(0, 1);

    pair.client_conn_mut(client_ch)
        .set_max_path_id(Instant::now(), 1);
    pair.drive_client();

    // Client will not have received any CIDs before trying to open a path,
    // resulting in RemoteCidsExhausted error.
    let local = pair.client.addr;
    let remote = pair.server.addr;
    assert_matches!(
        pair.client_conn_mut(client_ch)
            .open_path(local, remote, Instant::now()),
        Err(PathError::RemoteCidsExhausted)
    );
    pair.drive();

    // Client will send a PATH_CIDS_BLOCKED frame with a the next sequence number to 0.
    // The server will issue an entire batch of CIDs for the path.
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .stats()
            .frame_tx
            .path_cids_blocked,
        1
    );
    assert_eq!(
        pair.server_conn_mut(server_ch)
            .stats()
            .frame_rx
            .path_cids_blocked,
        1
    );
}

#[test]
fn cid_initial_issued() {
    let _guard = subscribe();
    const ACTIVE_CID_LIMIT: u64 = CidQueue::LEN as _;
    let (mut pair, client_ch, _server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_stats = pair.client_conn_mut(client_ch).stats();

    // Peers do not send NEW_CONNECTION_ID frames when multipath is enabled
    assert_eq!(client_stats.frame_tx.new_connection_id, 0);
    assert_eq!(
        client_stats.frame_tx.path_new_connection_id,
        (MAX_ADD_PATHS + 1) as u64 * ACTIVE_CID_LIMIT
    );

    // During the handshake, the client sends the first CIDs in the Long Header packet. As it is not crypted,
    // the server later asks the client to retire it.
    assert_eq!(client_stats.frame_rx.new_connection_id, 0);
    assert_eq!(
        client_stats.frame_rx.path_new_connection_id,
        (MAX_ADD_PATHS + 1) as u64 * ACTIVE_CID_LIMIT - 1
    );
    assert_eq!(client_stats.frame_rx.path_retire_connection_id, 1);
}

#[test]
fn cid_rotation() {
    let _guard = subscribe();
    const CID_TIMEOUT: Duration = Duration::from_secs(2);
    const TOTAL_PATHS: u64 = (MAX_ADD_PATHS + 1) as u64;

    let cid_generator_factory: fn() -> Box<dyn ConnectionIdGenerator> =
        || Box::new(*RandomConnectionIdGenerator::new(8).set_lifetime(CID_TIMEOUT));

    // Only test cid rotation on server side to have a clear output trace
    let server_cfg = ServerConfig {
        transport: Arc::new(TransportConfig {
            max_additional_paths: Some(MAX_ADD_PATHS),
            packet_scheduler: Some(Arc::new(RoundRobinSchedulerConfig)),
            ..TransportConfig::default()
        }),
        ..server_config()
    };

    let server = Endpoint::new(
        Arc::new(EndpointConfig {
            connection_id_generator_factory: Arc::new(cid_generator_factory),
            ..EndpointConfig::default()
        }),
        Some(Arc::new(server_cfg)),
        true,
        None,
    );
    let client = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);

    let mut pair = Pair::new_from_endpoint(client, server);
    let client_cfg = ClientConfig {
        transport: Arc::new(TransportConfig {
            max_additional_paths: Some(MAX_ADD_PATHS),
            packet_scheduler: Some(Arc::new(RoundRobinSchedulerConfig)),
            ..TransportConfig::default()
        }),
        ..client_config()
    };

    let (_, server_ch) = pair.connect_with(client_cfg);

    let mut round: u64 = 1;
    let mut stop = pair.time;
    let end = pair.time + 5 * CID_TIMEOUT;

    let mut active_cid_num = CidQueue::LEN as u64 + 1;
    active_cid_num = active_cid_num.min(LOC_CID_COUNT);
    let mut left_bound = 0;
    let mut right_bound = active_cid_num - 1;

    while pair.time < end {
        stop += CID_TIMEOUT;
        // Run a while until PushNewCID timer fires
        while pair.time < stop {
            if !pair.step() {
                if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                    pair.time = time;
                }
            }
        }
        info!(
            "Checking active cid sequence range before {:?} seconds",
            round * CID_TIMEOUT.as_secs()
        );
        let _bound = (left_bound, right_bound);
        for path_id in 0..MAX_ADD_PATHS + 1 {
            assert_matches!(
                pair.server_conn_mut(server_ch)
                    .active_local_cid_seq(PathId(path_id)),
                _bound
            );
        }
        round += 1;
        left_bound += active_cid_num;
        right_bound += active_cid_num;
        pair.drive_server();
    }
    // Decrement by 1 because only complete rounds are counted
    round -= 1;

    let stats = pair.server_conn_mut(server_ch).stats();
    dbg!(&stats);

    // Peers should never send any NEW_CONNECTION_ID or RETIRE_CONNECTION_ID frames when multipath is enabled.
    assert_eq!(stats.frame_tx.new_connection_id, 0);
    assert_eq!(stats.frame_rx.new_connection_id, 0);
    assert_eq!(stats.frame_tx.retire_connection_id, 0);
    assert_eq!(stats.frame_rx.retire_connection_id, 0);

    let cids_batch: u64 = TOTAL_PATHS as u64 * CidQueue::LEN as u64;
    // Initial CID in Long Header is not counted in the stats as a PATH_NEW_CONNECTION_ID frame
    let initial_batch = cids_batch - 1;
    // The final round only pushes one set of CIDs with expires_before, the round is not run
    // to completion to wait for the expiry messages from the client.
    let final_round: u64 = TOTAL_PATHS as u64;
    let retire_batch = cids_batch;
    assert_eq!(
        stats.frame_rx.path_retire_connection_id % retire_batch,
        0,
        "unexpected remainder when deriving completed CID rotation rounds"
    );
    let completed_rounds = stats.frame_rx.path_retire_connection_id / retire_batch;
    // Allow for the last round to complete slightly after the timer horizon.
    assert!(
        completed_rounds >= round.saturating_sub(1),
        "completed rounds ({completed_rounds}) fell short of expected lower bound {}",
        round.saturating_sub(1)
    );
    let path_new_cids = initial_batch + cids_batch * completed_rounds + final_round;
    tracing::debug!(
        "Metrics: cids_batch={cids_batch}, initial_batch={initial_batch}, configured_rounds={round}, completed_rounds={completed_rounds}, final_round={final_round}, path_new_cids={path_new_cids}"
    );
    assert_eq!(stats.frame_tx.path_new_connection_id, path_new_cids);

    // Server expires the CID of the initial sent by the client.
    assert_eq!(stats.frame_tx.path_retire_connection_id, 1);

    // Client does not expire CIDs, only the initial set for all the paths.
    // The Initial CID is retired by the server after handshake.
    assert_eq!(
        stats.frame_rx.path_new_connection_id,
        TOTAL_PATHS as u64 * CidQueue::LEN as u64
    );

    let path_retire_cids = TOTAL_PATHS as u64 * CidQueue::LEN as u64 * completed_rounds;
    assert_eq!(stats.frame_rx.path_retire_connection_id, path_retire_cids);
}

#[test]
fn cid_retirement() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    // Server retires current active remote CIDs
    for path_id in 0..MAX_ADD_PATHS + 1 {
        pair.server_conn_mut(server_ch)
            .rotate_local_cid(PathId(path_id), 1, Instant::now());
    }

    pair.drive();
    // Any unexpected behavior may trigger TransportError::CONNECTION_ID_LIMIT_ERROR
    assert!(!pair.client_conn_mut(client_ch).is_closed());
    assert!(!pair.server_conn_mut(server_ch).is_closed());

    for path_id in 0..MAX_ADD_PATHS + 1 {
        assert_matches!(
            pair.client_conn_mut(client_ch)
                .active_rem_cid_seq(PathId(path_id)),
            1
        );
    }

    let mut active_cid_num = CidQueue::LEN as u64;
    active_cid_num = active_cid_num.min(LOC_CID_COUNT);

    let next_retire_prior_to = active_cid_num + 1;
    // Server retires all valid remote CIDs
    for path_id in 0..MAX_ADD_PATHS + 1 {
        pair.client_conn_mut(client_ch)
            .ping_on_path(PathId(path_id));
        pair.server_conn_mut(server_ch).rotate_local_cid(
            PathId(path_id),
            next_retire_prior_to,
            Instant::now(),
        );
    }
    pair.drive();
    assert!(!pair.client_conn_mut(client_ch).is_closed());
    assert!(!pair.server_conn_mut(server_ch).is_closed());

    for path_id in 0..MAX_ADD_PATHS + 1 {
        assert_eq!(
            pair.client_conn_mut(client_ch)
                .active_rem_cid_seq(PathId(path_id)),
            next_retire_prior_to,
        );
    }
}

#[test]
fn open_path() {
    let _guard = subscribe();
    let (mut pair, client_ch, _server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    let path_id = pair
        .client_conn_mut(client_ch)
        .open_path(client_addr, server_addr, Instant::now())
        .unwrap();
    pair.drive();
    let client_conn = pair.client_conn_mut(client_ch);
    assert_matches!(
        client_conn.poll().unwrap(),
        Event::Path(PathEvent::Validated { id  }) if id == path_id
    );
    assert!(client_conn.poll().is_none());

    let server_conn = pair.server_conn_mut(client_ch);
    assert_matches!(
        server_conn.poll().unwrap(),
        Event::Path(PathEvent::Opened { id, addr }) if id == path_id && addr == server_addr
    );
    assert_matches!(
        server_conn.poll().unwrap(),
        Event::Path(PathEvent::Validated { id  }) if id == path_id
    );
    assert!(server_conn.poll().is_none());
}

#[test]
fn path_validation_failure() {
    let _guard = subscribe();
    let (mut pair, client_ch, _) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let wrong_server_addr = SocketAddr::new(
        Ipv6Addr::LOCALHOST.into(),
        // Ipv6Addr::new(9, 8, 7, 6, 5, 4, 3, 2).into(),
        SERVER_PORTS.lock().unwrap().next().unwrap(),
    );
    let client_addr = pair.client.addr;
    let path_id = pair
        .client_conn_mut(client_ch)
        .open_path(client_addr, wrong_server_addr, Instant::now())
        .unwrap();

    pair.drive();
    let client_conn = pair.client_conn_mut(client_ch);
    assert_matches!(
        client_conn.poll().unwrap(),
        Event::Path(PathEvent::LocallyClosed { id, error: PathError::ValidationFailed  }) if id == path_id
    );

    let server_conn = pair.server_conn_mut(client_ch);
    assert_matches!(
        server_conn.poll().unwrap(),
        Event::Path(PathEvent::Closed { id, error_code: TransportErrorCode::PATH_UNSTABLE_OR_POOR }) if id == path_id
    );
}

#[test]
fn path_abandon_unconfirmed() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    let path_id = pair
        .client_conn_mut(client_ch)
        .open_path(client_addr, server_addr, Instant::now())
        .unwrap();
    pair.drive();

    // Clear any existing events
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    assert!(
        pair.client_conn_mut(client_ch)
            .close_path(Instant::now(), path_id)
            .is_ok()
    );

    // Block the server from sending the PATH_ABANDON frame by clearing its inbound queue
    while pair.blackhole_step(true, false) {}

    assert_matches!(
        pair.client_conn_mut(client_ch).poll().unwrap(),
        Event::ConnectionLost {
            reason: ConnectionError::ConnectionClosed(ConnectionClose {
                error_code: TransportErrorCode::PROTOCOL_VIOLATION,
                frame_type: frame::MaybeFrame::Known(FrameType::PathAbandon),
                ..
            })
        }
    );
}

#[test]
fn close_path() {
    let _guard = subscribe();
    const PATH_ID: PathId = PathId(0);

    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    let _path_id = pair
        .client_conn_mut(client_ch)
        .open_path(client_addr, server_addr, Instant::now())
        .unwrap();
    pair.drive();

    let client_conn = pair.client_conn_mut(client_ch);
    client_conn.poll().unwrap(); // Validated
    assert!(client_conn.close_path(Instant::now(), PATH_ID).is_ok());
    pair.drive();
    let client_conn = pair.client_conn_mut(client_ch);
    assert_matches!(
        client_conn.poll().unwrap(),
        Event::Path(PathEvent::Closed { id, error_code: TransportErrorCode::APPLICATION_ABANDON_PATH }) if id == PATH_ID
    );
    assert_matches!(
        client_conn.poll().unwrap(),
        Event::Path(PathEvent::Abandoned { id, .. }) if id == PATH_ID
    );
    assert!(client_conn.poll().is_none());

    let server_conn = pair.server_conn_mut(server_ch);
    server_conn.poll().unwrap(); // Opened
    server_conn.poll().unwrap(); // Validated
    assert_matches!(server_conn.poll().unwrap(),
        Event::Path(PathEvent::Closed { id, error_code: TransportErrorCode::APPLICATION_ABANDON_PATH }) if id == PATH_ID
    );
    assert_matches!(
        server_conn.poll().unwrap(),
        Event::Path(PathEvent::Abandoned { id, .. }) if id == PATH_ID
    );
    assert!(server_conn.poll().is_none());

    let stats = server_conn.stats();
    assert_eq!(stats.frame_tx.path_abandon, 1);
    assert_eq!(stats.frame_rx.path_abandon, 1);
}

#[test]
fn close_last_path() {
    let _guard = subscribe();
    let (mut pair, client_ch, _server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_conn = pair.client_conn_mut(client_ch);
    let err = client_conn
        .close_path(Instant::now(), PathId::INITIAL)
        .err()
        .unwrap();
    assert_matches!(err, ClosePathError::LastPath);
}

#[test]
fn stateless_reset_token() {
    let _guard = subscribe();

    let mut key_material = vec![0; 64];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut key_material);
    let reset_key = hmac::Key::new(hmac::HMAC_SHA256, &key_material);
    let mut endpoint_config = EndpointConfig::new(Arc::new(reset_key));
    endpoint_config.cid_generator(move || Box::new(HashedConnectionIdGenerator::from_key(0)));
    let endpoint_config = Arc::new(endpoint_config);

    let multipath_transport_cfg = Arc::new(TransportConfig {
        max_additional_paths: Some(MAX_ADD_PATHS),
        packet_scheduler: Some(Arc::new(MinRTTSchedulerConfig)),
        ..TransportConfig::default()
    });
    let server_cfg = Arc::new(ServerConfig {
        transport: multipath_transport_cfg.clone(),
        ..server_config()
    });

    let server = Endpoint::new(endpoint_config.clone(), Some(server_cfg), true, None);
    let client = Endpoint::new(endpoint_config.clone(), None, true, None);

    let mut pair = Pair::new_from_endpoint(client, server);
    let client_cfg = ClientConfig {
        transport: multipath_transport_cfg,
        ..client_config()
    };
    let (client_ch, server_ch) = pair.connect_with(client_cfg);
    pair.drive();

    // Open additional path
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    let path_id_1 = pair
        .client_conn_mut(client_ch)
        .open_path(client_addr, server_addr, Instant::now())
        .unwrap();
    pair.drive();

    // Poll remaining events
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // A server restart simulation
    let new_server_cfg = Arc::new(ServerConfig {
        transport: Arc::new(TransportConfig {
            max_additional_paths: Some(MAX_ADD_PATHS),
            packet_scheduler: Some(Arc::new(MinRTTSchedulerConfig)),
            ..TransportConfig::default()
        }),
        ..server_config()
    });
    pair.server.endpoint = Endpoint::new(endpoint_config, Some(new_server_cfg), true, None);

    // Client pings on path 1 - should trigger stateless resets from server
    pair.client_conn_mut(client_ch).ping_on_path(path_id_1);
    pair.drive();

    assert_matches!(
        pair.client_conn_mut(client_ch).poll().unwrap(),
        Event::ConnectionLost {
            reason: ConnectionError::Reset
        }
    );
}

#[test]
fn paths_available_backup() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    let client_conn = pair.client_conn_mut(client_ch);
    let path_one = client_conn
        .open_path(client_addr, server_addr, Instant::now())
        .unwrap();
    pair.drive();

    // Set path status to backup on path INITIAL and path_one
    let client_conn = pair.client_conn_mut(client_ch);
    client_conn
        .set_path_status(PathId::INITIAL, PathStatusType::Backup)
        .unwrap();
    // client_conn
    //     .set_path_status(path_one, PathStatusType::Backup)
    //     .unwrap();
    pair.drive();

    // Poll remaining events
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Open bidirectional stream and send data
    let s = pair.client_streams(client_ch).open(Dir::Bi).unwrap();

    const MSG: &[u8] = b"hello";
    pair.client_send_on_path(client_ch, s, path_one)
        .write(MSG)
        .unwrap();
    pair.drive();

    // Server receives the stream opened event
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Bi, Some(path_one)), Some(stream) if stream == s);

    // Server reads the data
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG
    );
    let _ = chunks.finalize();

    // Server sends response back
    pair.server_send_on_path(server_ch, s, path_one)
        .write(MSG)
        .unwrap();
    pair.drive();

    // Client receives the data
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Stream(StreamEvent::Readable { id })) if id == s
    );
    let mut recv = pair.client_recv(client_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG
    );
    let _ = chunks.finalize();

    // Client SHOULD have sent stream data on path ID 1 but could have received on either path
}

#[test]
fn key_update() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    let client_conn = pair.client_conn_mut(client_ch);
    let add_path = client_conn
        .open_path(client_addr, server_addr, Instant::now())
        .unwrap();
    pair.drive();

    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    let s = pair
        .client_conn_mut(client_ch)
        .streams()
        .open(Dir::Bi)
        .expect("couldn't open first stream");

    const MSG1: &[u8] = b"hello1";
    pair.client_send(client_ch, s).write(MSG1).unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Bi, Some(PathId::INITIAL)), Some(stream) if stream == s);
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG1
    );
    let _ = chunks.finalize();

    info!("initiating key update");
    pair.client_conn_mut(client_ch).force_key_update();

    const MSG2: &[u8] = b"hello2";
    pair.client_send(client_ch, s).write(MSG2).unwrap();
    pair.drive();

    assert_matches!(pair.server_conn_mut(server_ch).poll(), Some(Event::Stream(StreamEvent::Readable { id })) if id == s);
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 6 && chunk.bytes == MSG2
    );
    let _ = chunks.finalize();

    assert_eq!(
        pair.client_conn_mut(client_ch)
            .path_stats(PathId::INITIAL)
            .unwrap()
            .lost_packets,
        0
    );
    assert_eq!(
        pair.server_conn_mut(server_ch)
            .path_stats(PathId::INITIAL)
            .unwrap()
            .lost_packets,
        0
    );

    assert!(
        pair.client_conn_mut(client_ch)
            .close_path(Instant::now(), PathId::INITIAL)
            .is_ok()
    );
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    const MSG3: &[u8] = b"hello3";
    pair.client_send_on_path(client_ch, s, add_path)
        .write(MSG3)
        .unwrap();
    pair.drive();

    assert_matches!(pair.server_conn_mut(server_ch).poll(), Some(Event::Stream(StreamEvent::Readable { id })) if id == s);
    assert_matches!(pair.server_conn_mut(server_ch).poll(), None);
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 12 && chunk.bytes == MSG3
    );
    let _ = chunks.finalize();

    assert_eq!(
        pair.client_conn_mut(client_ch)
            .path_stats(add_path)
            .unwrap()
            .lost_packets,
        0
    );

    assert_eq!(
        pair.server_conn_mut(server_ch)
            .path_stats(add_path)
            .unwrap()
            .lost_packets,
        0
    );
}

#[test]
fn zero_rtt() {
    let _guard = subscribe();

    // Build a multipath-enabled pair with address validation (needed for 0-RTT)
    let multipath_transport_cfg = Arc::new(TransportConfig {
        max_additional_paths: Some(MAX_ADD_PATHS),
        packet_scheduler: Some(Arc::new(MinRTTSchedulerConfig)),
        ..TransportConfig::default()
    });
    let server_cfg = Arc::new(ServerConfig {
        transport: multipath_transport_cfg.clone(),
        ..server_config()
    });
    let server = Endpoint::new(Default::default(), Some(server_cfg), true, None);
    let client = Endpoint::new(Default::default(), None, true, None);

    let mut pair = Pair::new_from_endpoint(client, server);
    pair.server.handle_incoming = Box::new(validate_incoming);

    let client_cfg = ClientConfig {
        transport: multipath_transport_cfg.clone(),
        ..client_config()
    };

    // Establish initial multipath connection
    let (client_ch, server_ch) = pair.connect_with(client_cfg.clone());
    pair.drive();

    // Drain path Issued events
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Open an additional path
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    let path_one = pair
        .client_conn_mut(client_ch)
        .open_path(client_addr, server_addr, Instant::now())
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Close the initial path, keeping only the additional path
    pair.client_conn_mut(client_ch)
        .close_path(Instant::now(), PathId::INITIAL)
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Send data on the remaining path to confirm it works
    let s = pair.client_streams(client_ch).open(Dir::Bi).unwrap();
    const MSG1: &[u8] = b"before 0rtt";
    pair.client_send_on_path(client_ch, s, path_one)
        .write(MSG1)
        .unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Bi, Some(path_one)), Some(stream) if stream == s);
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG1
    );
    let _ = chunks.finalize();

    // Gracefully close the connection to preserve the session ticket for 0-RTT
    pair.client
        .connections
        .get_mut(&client_ch)
        .unwrap()
        .close(pair.time, VarInt(0), [][..].into());
    pair.drive();

    // Change client address to simulate reconnecting from a different port
    pair.client.addr = SocketAddr::new(
        Ipv6Addr::LOCALHOST.into(),
        CLIENT_PORTS.lock().unwrap().next().unwrap(),
    );

    // Reconnect with 0-RTT
    info!("resuming session with 0-RTT");
    let client_ch = pair.begin_connect(client_cfg);
    assert!(pair.client_conn_mut(client_ch).has_0rtt());

    // Send 0-RTT data before handshake completes
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    const MSG_0RTT: &[u8] = b"Hello, 0-RTT multipath!";
    pair.client_send(client_ch, s).write(MSG_0RTT).unwrap();
    pair.drive();

    // Verify 0-RTT was accepted
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::HandshakeDataReady)
    );
    assert_matches!(
        pair.client_conn_mut(client_ch).poll(),
        Some(Event::Connected)
    );
    assert!(pair.client_conn_mut(client_ch).accepted_0rtt());

    let server_ch = pair.server.assert_accept();

    // Drain all events on the new multipath connection (Issued, HandshakeDataReady, Connected, Stream)
    let mut got_stream_opened = false;
    while let Some(ev) = pair.server_conn_mut(server_ch).poll() {
        if matches!(ev, Event::Stream(StreamEvent::Opened { dir: Dir::Uni })) {
            got_stream_opened = true;
        }
    }
    assert!(
        got_stream_opened,
        "server should have received the 0-RTT stream"
    );

    // Verify server received the 0-RTT data
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni, Some(PathId::INITIAL)), Some(stream) if stream == s);
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG_0RTT
    );
    let _ = chunks.finalize();

    // Drain remaining client events (Issued, etc.)
    while pair.client_conn_mut(client_ch).poll().is_some() {}

    // Verify multipath still works after 0-RTT: open an additional path
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    let add_path = pair
        .client_conn_mut(client_ch)
        .open_path(client_addr, server_addr, Instant::now())
        .unwrap();
    pair.drive();

    let client_conn = pair.client_conn_mut(client_ch);
    assert_matches!(
        client_conn.poll().unwrap(),
        Event::Path(PathEvent::Validated { id }) if id == add_path
    );

    assert_eq!(
        pair.client_conn_mut(client_ch)
            .path_stats(PathId::INITIAL)
            .unwrap()
            .lost_packets,
        0
    );
}

#[test]
fn datagram_send_on_path() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // Open and validate a second path
    let path_id = pair
        .client_conn_mut(client_ch)
        .open_path(client_addr, server_addr, Instant::now())
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    const DATA: &[u8] = b"datagram on second path";

    let rx_initial_before = pair
        .server_conn_mut(server_ch)
        .path_stats(PathId::INITIAL)
        .unwrap()
        .received_packets;
    let rx_path_before = pair
        .server_conn_mut(server_ch)
        .path_stats(path_id)
        .unwrap()
        .received_packets;

    pair.client_datagrams(client_ch)
        .send_on_path(path_id, DATA.into(), false)
        .unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::DatagramReceived)
    );
    assert_eq!(pair.server_datagrams(server_ch).recv().unwrap(), DATA);
    assert_matches!(pair.server_datagrams(server_ch).recv(), None);

    assert_eq!(
        pair.server_conn_mut(server_ch)
            .path_stats(PathId::INITIAL)
            .unwrap()
            .received_packets,
        rx_initial_before
    );
    assert!(
        pair.server_conn_mut(server_ch)
            .path_stats(path_id)
            .unwrap()
            .received_packets
            > rx_path_before
    );

    // Sending on a non-existent path must fail
    assert_matches!(
        pair.client_datagrams(client_ch)
            .send_on_path(PathId(0xFF), b"nope".as_ref().into(), false),
        Err(SendDatagramError::UnsupportedByPath)
    );
}

// Verify that when a higher-indexed bi-directional stream's data arrives first on a path,
// the lower-indexed stream(s) are held in `pending_streams` and only attributed to the
// path once their own data arrives on that path.
#[test]
fn implicit_open_bi() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    let path_one = pair
        .client_conn_mut(client_ch)
        .open_path(client_addr, server_addr, Instant::now())
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    let s1 = pair.client_streams(client_ch).open(Dir::Bi).unwrap();
    let s2 = pair.client_streams(client_ch).open(Dir::Bi).unwrap();
    assert!(
        s1.index() < s2.index(),
        "s1 must have the lower stream index"
    );

    const MSG_S2: &[u8] = b"s2 data";
    pair.client_send_on_path(client_ch, s2, path_one)
        .write(MSG_S2)
        .unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
    );

    assert_matches!(
        pair.server_streams(server_ch).accept(Dir::Bi, Some(path_one)),
        Some(stream) if stream == s2
    );
    assert_matches!(
        pair.server_streams(server_ch)
            .accept(Dir::Bi, Some(path_one)),
        None,
        "s1 should not yet be attributable to path_one"
    );

    const MSG_S1: &[u8] = b"s1 data";
    pair.client_send_on_path(client_ch, s1, path_one)
        .write(MSG_S1)
        .unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
    );

    assert_matches!(
        pair.server_streams(server_ch).accept(Dir::Bi, Some(path_one)),
        Some(stream) if stream == s1
    );
    assert_matches!(
        pair.server_streams(server_ch)
            .accept(Dir::Bi, Some(path_one)),
        None
    );

    let mut recv = pair.server_recv(server_ch, s2);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(chunks.next(usize::MAX), Ok(Some(chunk)) if chunk.bytes == MSG_S2);
    let _ = chunks.finalize();

    let mut recv = pair.server_recv(server_ch, s1);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(chunks.next(usize::MAX), Ok(Some(chunk)) if chunk.bytes == MSG_S1);
    let _ = chunks.finalize();
}

#[test]
fn implicit_open_uni() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    let path_one = pair
        .client_conn_mut(client_ch)
        .open_path(client_addr, server_addr, Instant::now())
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    let s1 = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let s2 = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    assert!(
        s1.index() < s2.index(),
        "s1 must have the lower stream index"
    );

    const MSG_S2: &[u8] = b"s2 data";
    pair.client_send_on_path(client_ch, s2, path_one)
        .write(MSG_S2)
        .unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Uni }))
    );

    // Lowered-numbered uni stream are opened implicitly
    assert_matches!(
        pair.server_streams(server_ch).accept(Dir::Uni, None),
        Some(stream) if stream == s1
    );
    assert_matches!(
        pair.server_streams(server_ch).accept(Dir::Uni, None),
        Some(stream) if stream == s2
    );

    const MSG_S1: &[u8] = b"s1 data";
    pair.client_send_on_path(client_ch, s1, path_one)
        .write(MSG_S1)
        .unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Readable { id: stream })) if stream == s1
    );

    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni, None), None);

    let mut recv = pair.server_recv(server_ch, s2);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(chunks.next(usize::MAX), Ok(Some(chunk)) if chunk.bytes == MSG_S2);
    let _ = chunks.finalize();

    let mut recv = pair.server_recv(server_ch, s1);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(chunks.next(usize::MAX), Ok(Some(chunk)) if chunk.bytes == MSG_S1);
    let _ = chunks.finalize();
}
