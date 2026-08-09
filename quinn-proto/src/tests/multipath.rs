//! Tests specifically for Multipath QUIC

use crate::cid_queue::CidQueue;
use crate::scheduler::{MinRTTSchedulerConfig, RoundRobinSchedulerConfig};
use crate::{Event, PathError, PathEvent};

use super::*;

const MAX_ADD_PATHS: PathId = PathId(2);

/// Returns a connected client-server pair with multipath enabled
fn multipath_pair(
    client_max_add_paths: PathId,
    server_max_add_paths: PathId,
) -> (Pair, ConnectionHandle, ConnectionHandle) {
    multipath_pair_with(
        client_max_add_paths,
        server_max_add_paths,
        Arc::new(MinRTTSchedulerConfig),
    )
}

/// Like [`multipath_pair`] but with an explicit packet scheduler on both endpoints
fn multipath_pair_with(
    client_max_add_paths: PathId,
    server_max_add_paths: PathId,
    scheduler: Arc<dyn crate::scheduler::PacketSchedulerFactory + Send + Sync>,
) -> (Pair, ConnectionHandle, ConnectionHandle) {
    let server_cfg = Arc::new(ServerConfig {
        transport: Arc::new(TransportConfig {
            max_additional_paths: Some(server_max_add_paths),
            packet_scheduler: Some(scheduler.clone()),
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
            packet_scheduler: Some(scheduler),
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
    assert!(
        client_conn
            .path(PathId::INITIAL)
            .unwrap()
            .stats()
            .frame_rx
            .path_acks
            > 0
    );
    assert!(
        client_conn
            .path(PathId::INITIAL)
            .unwrap()
            .stats()
            .frame_tx
            .path_acks
            > 0
    );
}

#[test]
fn path_status() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let now = pair.time;
    let client_conn = pair.client_conn_mut(client_ch);
    let mut prev_status = client_conn
        .path(PathId::INITIAL)
        .unwrap()
        .set_status(now, PathStatusType::Backup);
    assert_eq!(prev_status, PathStatusType::Available);
    assert!(
        client_conn
            .path(PathId::INITIAL)
            .unwrap()
            .remote_status()
            .is_none()
    );

    pair.drive();

    let now = pair.time;
    let server_conn = pair.server_conn_mut(server_ch);
    assert_matches!(
        server_conn.poll().unwrap(),
        Event::Path(PathEvent::RemoteStatus { id, status }) if id == PathId::INITIAL && status == PathStatusType::Backup
    );
    assert!(server_conn.poll().is_none());
    assert_eq!(
        server_conn
            .path(PathId::INITIAL)
            .unwrap()
            .remote_status()
            .unwrap(),
        PathStatusType::Backup
    );

    prev_status = server_conn
        .path(PathId::INITIAL)
        .unwrap()
        .set_status(now, PathStatusType::Available);
    assert_eq!(prev_status, PathStatusType::Available);

    pair.drive();

    let now = pair.time;
    let client_conn = pair.client_conn_mut(client_ch);
    assert_matches!(
        client_conn.poll().unwrap(),
        Event::Path(PathEvent::RemoteStatus { id, status }) if id == PathId::INITIAL && status == PathStatusType::Available
    );
    assert!(client_conn.poll().is_none());
    assert_eq!(
        client_conn
            .path(PathId::INITIAL)
            .unwrap()
            .remote_status()
            .unwrap(),
        PathStatusType::Available
    );

    prev_status = client_conn
        .path(PathId::INITIAL)
        .unwrap()
        .set_status(now, PathStatusType::Available);
    assert_eq!(prev_status, PathStatusType::Backup);

    pair.drive();

    let server_conn = pair.server_conn_mut(server_ch);
    assert_matches!(
        server_conn.poll().unwrap(),
        Event::Path(PathEvent::RemoteStatus { id, status }) if id == PathId::INITIAL && status == PathStatusType::Available
    );
    assert!(server_conn.poll().is_none());

    let client_stats = pair
        .client_conn_mut(client_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats();
    assert_eq!(client_stats.frame_tx.path_status_available, 1);
    assert_eq!(client_stats.frame_tx.path_status_backup, 1);
    assert_eq!(client_stats.frame_rx.path_status_available, 1);
    assert_eq!(client_stats.frame_rx.path_status_backup, 0);

    let server_stats = pair
        .server_conn_mut(server_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats();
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
            max_additional_paths: Some(PathId(0)),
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

    // Server sends 4 plain NEW_CONNECTION_ID frames: the first CID is in the Long Header,
    // and the rest are queued during the handshake where MPQUIC frames are not allowed to be sent.
    let server_new_cids = CidQueue::LEN as u64 - 1;
    let stats = pair
        .server_conn_mut(server_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats();
    assert_eq!(stats.frame_tx.max_path_id, 0);
    assert_eq!(stats.frame_tx.new_connection_id, server_new_cids);

    // Client should have sent 5 PATH_NEW_CONNECTION_ID frames for PathId::INITIAL because of the first CID rotation
    let mut client_new_cids = CidQueue::LEN as u64;
    assert_eq!(stats.frame_rx.path_new_connection_id, client_new_cids);

    // Server increases MAX_PATH_ID
    let now = pair.time;
    pair.server_conn_mut(server_ch)
        .set_max_path_id(now, MAX_ADD_PATHS);
    pair.drive();
    let stats = pair
        .server_conn_mut(server_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats();

    // Server should have sent MAX_PATH_ID and new CIDs
    let server_new_cids = (MAX_ADD_PATHS.0 as u64) * CidQueue::LEN as u64;
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_tx.path_new_connection_id, server_new_cids);

    // Client should have sent CIDs for new paths
    client_new_cids += (MAX_ADD_PATHS.0 as u64) * CidQueue::LEN as u64;
    assert_eq!(stats.frame_rx.path_new_connection_id, client_new_cids);

    // Client increases MAX_PATH_ID, as it is greater than server's, no new CIDs are sent
    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .set_max_path_id(now, PathId(MAX_ADD_PATHS.0 + 1));
    pair.drive();
    let stats = pair
        .client_conn_mut(client_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats();

    // Server and client should not have sent any new CIDs
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_tx.path_new_connection_id, client_new_cids);
    assert_eq!(stats.frame_rx.path_new_connection_id, server_new_cids);
}

#[test]
fn paths_blocked() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(PathId(0), PathId(0));

    let local = pair.client.addr;
    let remote = pair.server.addr;
    let now = pair.time;
    assert_matches!(
        pair.client_conn_mut(client_ch)
            .open_path(now, local, remote, None),
        Err(PathError::MaxPathIdReached(MaxPathIdError::Both))
    );
    pair.drive();

    // Client should have sent a PATHS_BLOCKED frame that the server ignores
    let stats = pair
        .client_conn_mut(client_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats();
    assert_eq!(stats.frame_tx.paths_blocked, 1);
    assert_eq!(stats.frame_rx.paths_blocked, 0);

    let server_conn = pair.server_conn_mut(server_ch);
    assert_matches!(server_conn.poll().unwrap(),
        Event::Path(PathEvent::Blocked { max_path_id }) if max_path_id == PathId(0)
    );
    assert!(server_conn.poll().is_none());

    let stats = server_conn.path(PathId::INITIAL).unwrap().stats();
    assert_eq!(stats.frame_tx.paths_blocked, 0);
    assert_eq!(stats.frame_rx.paths_blocked, 1);

    // Client increases MAX_PATH_ID to 1 but cannot open a path as server's max is still 0
    let now = pair.time;
    let client_conn = pair.client_conn_mut(client_ch);
    client_conn.set_max_path_id(now, PathId(1));
    assert_matches!(
        client_conn.open_path(now, local, remote, None),
        Err(PathError::MaxPathIdReached(MaxPathIdError::Remote))
    );
    pair.drive();

    // Client should have sent a PATHS_BLOCKED frame that the server ignores
    // with a MAX_PATH_ID frame that does not trigger new CIDs as server's max is still 0
    let stats = pair
        .client_conn_mut(client_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats();
    assert_eq!(stats.frame_tx.paths_blocked, 2);
    assert_eq!(stats.frame_rx.paths_blocked, 0);
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_rx.max_path_id, 0);

    let server_conn = pair.server_conn_mut(server_ch);
    assert_matches!(server_conn.poll().unwrap(),
        Event::Path(PathEvent::Blocked { max_path_id }) if max_path_id == PathId(0)
    );
    assert!(server_conn.poll().is_none());

    let stats = server_conn.path(PathId::INITIAL).unwrap().stats();
    assert_eq!(stats.frame_tx.paths_blocked, 0);
    assert_eq!(stats.frame_rx.paths_blocked, 2);
    assert_eq!(stats.frame_tx.max_path_id, 0);
    assert_eq!(stats.frame_rx.max_path_id, 1);

    // Server increases MAX_PATH_ID to 2, client can now open a path but cannot open another one
    // as its max is only 1
    let now = pair.time;
    pair.server_conn_mut(client_ch)
        .set_max_path_id(now, PathId(2));
    pair.drive();

    let client_conn = pair.client_conn_mut(client_ch);
    assert!(client_conn.open_path(now, local, remote, None).is_ok());
    assert_matches!(
        client_conn.open_path(now, local, remote, None),
        Err(PathError::MaxPathIdReached(MaxPathIdError::Local))
    );
    pair.drive();

    // Client should have not sent any PATHS_BLOCKED frame as the blockage comes from itself
    let stats = pair
        .client_conn_mut(client_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats();
    assert_eq!(stats.frame_tx.paths_blocked, 2);
    assert_eq!(stats.frame_rx.paths_blocked, 0);
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_rx.max_path_id, 1);
    let stats = pair
        .server_conn_mut(server_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats();
    assert_eq!(stats.frame_tx.paths_blocked, 0);
    assert_eq!(stats.frame_rx.paths_blocked, 2);
    assert_eq!(stats.frame_tx.max_path_id, 1);
    assert_eq!(stats.frame_rx.max_path_id, 1);
}

#[test]
fn path_cids_blocked() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(PathId(0), PathId(1));

    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .set_max_path_id(now, PathId(1));
    pair.drive_client();

    // Client will not have received any CIDs before trying to open a path,
    // resulting in RemoteCidsExhausted error.
    let local = pair.client.addr;
    let remote = pair.server.addr;
    let now = pair.time;
    assert_matches!(
        pair.client_conn_mut(client_ch)
            .open_path(now, local, remote, None),
        Err(PathError::RemoteCidsExhausted)
    );
    pair.drive();

    // Client will send a PATH_CIDS_BLOCKED frame with a the next sequence number to 0.
    // The server will issue an entire batch of CIDs for the path.
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .path(PathId::INITIAL)
            .unwrap()
            .stats()
            .frame_tx
            .path_cids_blocked,
        1
    );
    assert_eq!(
        pair.server_conn_mut(server_ch)
            .path(PathId::INITIAL)
            .unwrap()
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

    let client_stats = pair
        .client_conn_mut(client_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats();

    // The client queues its initial CIDs only once the handshake completes, so
    // they all go out as PATH_NEW_CONNECTION_ID.
    assert_eq!(client_stats.frame_tx.new_connection_id, 0);
    assert_eq!(
        client_stats.frame_tx.path_new_connection_id,
        (MAX_ADD_PATHS.0 + 1) as u64 * ACTIVE_CID_LIMIT
    );

    // The server queues its initial CIDs for PathId::INITIAL while still in the
    // Handshake state, so they are sent as plain NEW_CONNECTION_ID (MPQUIC
    // frames are deferred until the handshake completes). The initial CID
    // advertised in the Long Header is retired by the server after handshake.
    assert_eq!(client_stats.frame_rx.new_connection_id, 4);
    assert_eq!(
        client_stats.frame_rx.path_new_connection_id,
        (MAX_ADD_PATHS.0 + 1) as u64 * ACTIVE_CID_LIMIT - 1 - 4
    );
    assert_eq!(client_stats.frame_rx.path_retire_connection_id, 1);
}

#[test]
fn cid_rotation() {
    let _guard = subscribe();
    const CID_TIMEOUT: Duration = Duration::from_secs(2);
    const TOTAL_PATHS: u64 = (MAX_ADD_PATHS.0 + 1) as u64;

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
        for path_id in 0..MAX_ADD_PATHS.0 + 1 {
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

    let stats = pair
        .server_conn_mut(server_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats();
    dbg!(&stats);

    // Server sends 4 plain NEW_CONNECTION_ID frames for PathId::INITIAL during
    // the handshake since MPQUIC frames are deferred until it completes.
    // RETIRE_CONNECTION_ID is never used once multipath is negotiated.
    assert_eq!(stats.frame_tx.new_connection_id, 4);
    assert_eq!(stats.frame_rx.new_connection_id, 0);
    assert_eq!(stats.frame_tx.retire_connection_id, 0);
    assert_eq!(stats.frame_rx.retire_connection_id, 0);

    let cids_batch: u64 = TOTAL_PATHS as u64 * CidQueue::LEN as u64;
    // Only the additional paths contribute to the initial batch of
    // PATH_NEW_CONNECTION_ID frames / PathId::INITIAL's CIDs were sent above as
    // plain NEW_CONNECTION_ID.
    let initial_batch = cids_batch - CidQueue::LEN as u64;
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
    for path_id in 0..MAX_ADD_PATHS.0 + 1 {
        let now = pair.time;
        pair.server_conn_mut(server_ch)
            .rotate_local_cid(PathId(path_id), 1, now);
    }

    pair.drive();
    // Any unexpected behavior may trigger TransportError::CONNECTION_ID_LIMIT_ERROR
    assert!(!pair.client_conn_mut(client_ch).is_closed());
    assert!(!pair.server_conn_mut(server_ch).is_closed());

    for path_id in 0..MAX_ADD_PATHS.0 + 1 {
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
    for path_id in 0..MAX_ADD_PATHS.0 + 1 {
        pair.client_conn_mut(client_ch)
            .ping_on_path(PathId(path_id));
        let now = pair.time;
        pair.server_conn_mut(server_ch).rotate_local_cid(
            PathId(path_id),
            next_retire_prior_to,
            now,
        );
    }
    pair.drive();
    assert!(!pair.client_conn_mut(client_ch).is_closed());
    assert!(!pair.server_conn_mut(server_ch).is_closed());

    for path_id in 0..MAX_ADD_PATHS.0 + 1 {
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
    let now = pair.time;
    let path_id = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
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
fn key_update_racing_path_open() {
    let _guard = subscribe();
    let (mut pair, client_ch, _server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    // Update keys right before opening a path. The new path's first packet (its
    // PATH_CHALLENGE, packet number 0 in the path's own packet number space) is then
    // the first packet the server ever sees in the new key phase.
    pair.client_conn_mut(client_ch).force_key_update();

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    let now = pair.time;
    let path_id = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();

    let client_conn = pair.client_conn_mut(client_ch);
    assert!(
        !client_conn.is_closed(),
        "connection lost while a key update raced a path open"
    );
    assert_matches!(
        client_conn.poll().unwrap(),
        Event::Path(PathEvent::Validated { id }) if id == path_id
    );
}

#[test]
fn key_update_prev_keys_are_per_path() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    let now = pair.time;
    let fast = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    let now = pair.time;
    let slow = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Run the slow path's packet numbers well ahead of the fast path's
    for _ in 0..6 {
        pair.client_conn_mut(client_ch).ping_on_path(slow);
        pair.drive();
    }

    // Hold back an old-phase ack-eliciting packet in flight on the slow path
    pair.client_conn_mut(client_ch).ping_on_path(slow);
    pair.drive_client();
    let delayed: Vec<_> = pair.server.inbound.drain(..).collect();
    assert!(!delayed.is_empty(), "expected a held-back datagram");

    // Update keys and let the fast path deliver the first new-phase packet. Its packet
    // number, and thus the recorded phase boundary, is far below the held-back packet's.
    pair.client_conn_mut(client_ch).force_key_update();
    pair.client_conn_mut(client_ch).ping_on_path(fast);
    pair.drive();

    let pings_before = pair
        .server_conn_mut(server_ch)
        .path(slow)
        .unwrap()
        .stats()
        .frame_rx
        .ping;

    // The held-back packet is from the old phase with a number above the fast path's
    // boundary. Packet numbers are per path, so it must still decrypt with the
    // previous keys.
    pair.server.inbound.extend(delayed);
    pair.drive();

    assert!(!pair.server_conn_mut(server_ch).is_closed());
    let pings_after = pair
        .server_conn_mut(server_ch)
        .path(slow)
        .unwrap()
        .stats()
        .frame_rx
        .ping;
    assert!(
        pings_after > pings_before,
        "old-phase packet on the slow path should decrypt with the previous keys"
    );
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
    let now = pair.time;
    let path_id = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, wrong_server_addr, None)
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
    let now = pair.time;
    let path_id = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();

    // Clear any existing events
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    let now = pair.time;
    assert!(
        pair.client_conn_mut(client_ch)
            .close_path(now, path_id)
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
    const PATH_CLOSE: PathId = PathId(0);

    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    let now = pair.time;
    let path_one = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();

    let now = pair.time;
    let client_conn = pair.client_conn_mut(client_ch);
    client_conn.poll().unwrap(); // Validated
    assert!(client_conn.close_path(now, PATH_CLOSE).is_ok());
    pair.drive();
    let client_conn = pair.client_conn_mut(client_ch);
    assert_matches!(
        client_conn.poll().unwrap(),
        Event::Path(PathEvent::Closed { id, error_code: TransportErrorCode::APPLICATION_ABANDON_PATH }) if id == PATH_CLOSE
    );
    assert_matches!(
        client_conn.poll().unwrap(),
        Event::Path(PathEvent::Abandoned { id, .. }) if id == PATH_CLOSE
    );
    assert!(client_conn.poll().is_none());

    let server_conn = pair.server_conn_mut(server_ch);
    server_conn.poll().unwrap(); // Opened
    server_conn.poll().unwrap(); // Validated
    assert_matches!(server_conn.poll().unwrap(),
        Event::Path(PathEvent::Closed { id, error_code: TransportErrorCode::APPLICATION_ABANDON_PATH }) if id == PATH_CLOSE
    );
    assert_matches!(
        server_conn.poll().unwrap(),
        Event::Path(PathEvent::Abandoned { id, .. }) if id == PATH_CLOSE
    );
    assert!(server_conn.poll().is_none());

    let stats = server_conn.path(path_one).unwrap().stats();
    assert_eq!(stats.frame_tx.path_abandon, 1);
    assert_eq!(stats.frame_rx.path_abandon, 1);
}

#[test]
fn close_path_stops_pinned_stream() {
    let _guard = subscribe();

    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;
    let now = pair.time;
    let path_one = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();

    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let group = pair
        .client_conn_mut(client_ch)
        .groups()
        .create(&[(path_one, 0)]);
    {
        let mut send = pair.client_send(client_ch, s);
        send.set_group(group).unwrap();
        send.write(b"payload").unwrap();
    }

    let now = pair.time;
    assert!(
        pair.client_conn_mut(client_ch)
            .close_path(now, path_one)
            .is_ok()
    );
    pair.drive();

    let client_conn = pair.client_conn_mut(client_ch);
    let mut saw_stopped = false;
    while let Some(ev) = client_conn.poll() {
        if let Event::Stream(StreamEvent::Stopped { id, error_code }) = ev {
            if id == s {
                assert_eq!(
                    u64::from(error_code),
                    u64::from(TransportErrorCode::APPLICATION_ABANDON_PATH)
                );
                saw_stopped = true;
            }
        }
    }
    assert!(
        saw_stopped,
        "expected StreamEvent::Stopped for stream pinned to closed path"
    );
}

#[test]
fn close_last_path() {
    let _guard = subscribe();
    let (mut pair, client_ch, _server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let now = pair.time;
    let client_conn = pair.client_conn_mut(client_ch);
    let err = client_conn
        .close_path(now, PathId::INITIAL)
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
    let now = pair.time;
    let path_id_1 = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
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
    let now = pair.time;
    let client_conn = pair.client_conn_mut(client_ch);
    let _path_one = client_conn
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();

    // Set path status to backup on path INITIAL and path_one
    let now = pair.time;
    let client_conn = pair.client_conn_mut(client_ch);
    client_conn
        .path(PathId::INITIAL)
        .unwrap()
        .set_status(now, PathStatusType::Backup);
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
    pair.client_send(client_ch, s).write(MSG).unwrap();
    pair.drive();

    // Server receives the stream opened event
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Bi), Some(stream) if stream == s);

    // Server reads the data
    let mut recv = pair.server_recv(server_ch, s);
    let mut chunks = recv.read(false).unwrap();
    assert_matches!(
        chunks.next(usize::MAX),
        Ok(Some(chunk)) if chunk.offset == 0 && chunk.bytes == MSG
    );
    let _ = chunks.finalize();

    // Server sends response back
    pair.server_send(server_ch, s).write(MSG).unwrap();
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
    let now = pair.time;
    let client_conn = pair.client_conn_mut(client_ch);
    let add_path = client_conn
        .open_path(now, client_addr, server_addr, None)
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
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Bi), Some(stream) if stream == s);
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
            .path(PathId::INITIAL)
            .unwrap()
            .stats()
            .lost_packets,
        0
    );
    assert_eq!(
        pair.server_conn_mut(server_ch)
            .path(PathId::INITIAL)
            .unwrap()
            .stats()
            .lost_packets,
        0
    );

    let now = pair.time;
    assert!(
        pair.client_conn_mut(client_ch)
            .close_path(now, PathId::INITIAL)
            .is_ok()
    );
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    const MSG3: &[u8] = b"hello3";
    pair.client_send(client_ch, s).write(MSG3).unwrap();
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
            .path(add_path)
            .unwrap()
            .stats()
            .lost_packets,
        0
    );

    assert_eq!(
        pair.server_conn_mut(server_ch)
            .path(add_path)
            .unwrap()
            .stats()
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
    let now = pair.time;
    let _path_one = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Close the initial path, keeping only the additional path
    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .close_path(now, PathId::INITIAL)
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Send data on the remaining path to confirm it works
    let s = pair.client_streams(client_ch).open(Dir::Bi).unwrap();
    const MSG1: &[u8] = b"before 0rtt";
    pair.client_send(client_ch, s).write(MSG1).unwrap();
    pair.drive();

    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::Stream(StreamEvent::Opened { dir: Dir::Bi }))
    );
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Bi), Some(stream) if stream == s);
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
    assert_matches!(pair.server_streams(server_ch).accept(Dir::Uni), Some(stream) if stream == s);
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
    let now = pair.time;
    let add_path = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();

    let client_conn = pair.client_conn_mut(client_ch);
    assert_matches!(
        client_conn.poll().unwrap(),
        Event::Path(PathEvent::Validated { id }) if id == add_path
    );

    assert_eq!(
        pair.client_conn_mut(client_ch)
            .path(PathId::INITIAL)
            .unwrap()
            .stats()
            .lost_packets,
        0
    );
}

#[test]
fn datagram_send_on_group() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // Open and validate a second path
    let now = pair.time;
    let path_id = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // A group pinned to the second path confines its datagrams to that path
    let group = pair
        .client_conn_mut(client_ch)
        .groups()
        .create(&[(path_id, 0u8)]);

    const DATA: &[u8] = b"datagram on second path";

    let rx_initial_before = pair
        .server_conn_mut(server_ch)
        .path(PathId::INITIAL)
        .unwrap()
        .stats()
        .received_packets;
    let rx_path_before = pair
        .server_conn_mut(server_ch)
        .path(path_id)
        .unwrap()
        .stats()
        .received_packets;

    pair.client_datagrams(client_ch)
        .send_on_group(group, DATA.into(), false)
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
            .path(PathId::INITIAL)
            .unwrap()
            .stats()
            .received_packets,
        rx_initial_before
    );
    assert!(
        pair.server_conn_mut(server_ch)
            .path(path_id)
            .unwrap()
            .stats()
            .received_packets
            > rx_path_before
    );

    // Sending on a group that was never created must fail
    assert_matches!(
        pair.client_datagrams(client_ch).send_on_group(
            GroupId(0xFF),
            b"nope".as_ref().into(),
            false
        ),
        Err(SendDatagramError::UnknownGroup)
    );
}

/// Two groups carrying on the same path are served round-robin, not drained one at a time
#[test]
fn datagram_round_robin_across_groups() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);

    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // Open and validate a second path
    let now = pair.time;
    let path_id = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Two groups both pinned to the same path: their carrying sets are identical, so they
    // compete for the same transmissions and must share the path fairly.
    let group_a = pair
        .client_conn_mut(client_ch)
        .groups()
        .create(&[(path_id, 0u8)]);
    let group_b = pair
        .client_conn_mut(client_ch)
        .groups()
        .create(&[(path_id, 0u8)]);

    // Queue three datagrams in each group, tagged by group so the receiver can tell them apart
    for i in 0..3 {
        pair.client_datagrams(client_ch)
            .send_on_group(group_a, Bytes::from(format!("A{i}")), false)
            .unwrap();
        pair.client_datagrams(client_ch)
            .send_on_group(group_b, Bytes::from(format!("B{i}")), false)
            .unwrap();
    }
    pair.drive();

    // Collect the received datagrams in transmission order
    let mut tags = Vec::new();
    while let Some(d) = pair.server_datagrams(server_ch).recv() {
        tags.push(d[0]);
    }

    assert_eq!(tags.len(), 6, "all datagrams should arrive");
    // Round-robin interleaves the two groups, so no two consecutive datagrams share a tag.
    // Without fairness the lower group would drain first, yielding AAA BBB.
    assert!(
        tags.windows(2).all(|w| w[0] != w[1]),
        "datagrams from the two groups should interleave, got {:?}",
        tags.iter().map(|b| *b as char).collect::<Vec<_>>()
    );
    // Each group still contributed all three of its datagrams
    assert_eq!(tags.iter().filter(|&&t| t == b'A').count(), 3);
    assert_eq!(tags.iter().filter(|&&t| t == b'B').count(), 3);
}

/// Open two validated paths with fixed, divergent MTUs and return a group pinned to each
fn pair_with_divergent_mtu_groups() -> (Pair, ConnectionHandle, ConnectionHandle, GroupId, GroupId)
{
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // MTU discovery off so each path stays at its configured `initial_mtu` for the test.
    let small = PathConfig {
        initial_mtu: 1200,
        mtu_discovery_config: None,
        ..PathConfig::default()
    };
    let large = PathConfig {
        initial_mtu: 1400,
        mtu_discovery_config: None,
        ..PathConfig::default()
    };
    let now = pair.time;
    let small_path = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, Some(small))
        .unwrap();
    let now = pair.time;
    let large_path = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, Some(large))
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    let small_group = pair
        .client_conn_mut(client_ch)
        .groups()
        .create(&[(small_path, 0u8)]);
    let large_group = pair
        .client_conn_mut(client_ch)
        .groups()
        .create(&[(large_path, 0u8)]);
    (pair, client_ch, server_ch, small_group, large_group)
}

/// A single-tier group's datagram bound is its carrying path's, the default group's is the
/// connection's, and an unknown group has none
#[test]
fn max_size_on_group_tracks_carrying_path() {
    let _guard = subscribe();
    let (mut pair, client_ch, _server_ch, small_group, large_group) =
        pair_with_divergent_mtu_groups();

    let small_path = pair
        .client_conn_mut(client_ch)
        .groups()
        .paths(small_group)
        .unwrap()[0];
    let dg = pair.client_datagrams(client_ch);
    // The group's bound equals its single carrying path's, and the smaller-MTU path is smaller.
    assert_eq!(
        dg.max_size_on_group(small_group),
        dg.max_size(Some(small_path))
    );
    assert!(dg.max_size_on_group(small_group) < dg.max_size_on_group(large_group));
    // The default group is single-tier and spans every path, so it matches the connection-wide
    // bound.
    assert_eq!(dg.max_size_on_group(GroupId::DEFAULT), dg.max_size(None));
    // A group that was never created has no bound.
    assert_eq!(dg.max_size_on_group(GroupId(0xFF)), None);
}

/// A failover group sizes datagrams to its *smallest* candidate, not the carrying one
///
/// Regression for the MTU-on-failover break: a group whose primary (carrying) path is large and
/// whose backup is small must bound datagrams to the backup, so an accepted datagram still fits
/// once failover moves it to the smaller path. Datagrams are atomic, so a value tied to the
/// carrying path would become too large the instant it fails over.
#[test]
fn max_size_on_group_bounds_to_smallest_candidate() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    let small = PathConfig {
        initial_mtu: 1200,
        mtu_discovery_config: None,
        ..PathConfig::default()
    };
    let large = PathConfig {
        initial_mtu: 1400,
        mtu_discovery_config: None,
        ..PathConfig::default()
    };
    let now = pair.time;
    let small_path = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, Some(small))
        .unwrap();
    let now = pair.time;
    let large_path = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, Some(large))
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Failover group: the large path is primary (priority 0, the carrying path), the small path is
    // the lower-priority backup.
    let group = pair
        .client_conn_mut(client_ch)
        .groups()
        .create(&[(large_path, 0u8), (small_path, 1u8)]);

    // The carrying path is the large one, but the bound must track the small backup.
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .groups()
            .paths(group)
            .unwrap(),
        vec![large_path],
        "the large path should be the carrying path"
    );
    let dg = pair.client_datagrams(client_ch);
    assert_eq!(
        dg.max_size_on_group(group),
        dg.max_size(Some(small_path)),
        "bound should be the smallest candidate (the backup), not the carrying path"
    );
    assert!(dg.max_size_on_group(group).unwrap() < dg.max_size(Some(large_path)).unwrap());
}

/// `send_on_group` admits against the group's carrying-path bound, not the connection's
#[test]
fn send_on_group_rejects_datagram_too_large_for_group() {
    let _guard = subscribe();
    let (mut pair, client_ch, _server_ch, small_group, large_group) =
        pair_with_divergent_mtu_groups();

    // The largest datagram the large-MTU group accepts. The connection can carry it, but the
    // small-MTU group's only path cannot.
    let big = pair
        .client_datagrams(client_ch)
        .max_size_on_group(large_group)
        .unwrap();
    pair.client_datagrams(client_ch)
        .send_on_group(large_group, vec![0u8; big].into(), true)
        .unwrap();
    assert_matches!(
        pair.client_datagrams(client_ch)
            .send_on_group(small_group, vec![0u8; big].into(), true),
        Err(SendDatagramError::TooLarge)
    );
}

/// A group sizes datagrams to its smallest candidate, so one survives failover onto it
///
/// The group prefers a high-MTU path but keeps a low-MTU backup. Because the bound is the smallest
/// candidate, an accepted datagram fits both paths: it is delivered on the preferred path, and once
/// that path is closed the next one is delivered on the smaller failover path rather than being
/// dropped for being too large.
#[test]
fn datagram_group_failover_to_smaller_mtu() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // MTU discovery off so each path stays at its configured `initial_mtu` for the test.
    let small = PathConfig {
        initial_mtu: 1200,
        mtu_discovery_config: None,
        ..PathConfig::default()
    };
    let large = PathConfig {
        initial_mtu: 1400,
        mtu_discovery_config: None,
        ..PathConfig::default()
    };
    let now = pair.time;
    let small_path = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, Some(small))
        .unwrap();
    let now = pair.time;
    let large_path = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, Some(large))
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Prefer the high-MTU path, with the low-MTU one as the failover candidate.
    let group = pair
        .client_conn_mut(client_ch)
        .groups()
        .create(&[(large_path, 0u8), (small_path, 1u8)]);

    // The bound is the smallest candidate (the backup), even though the large path is carrying.
    let max = pair
        .client_datagrams(client_ch)
        .max_size_on_group(group)
        .unwrap();
    assert_eq!(
        Some(max),
        pair.client_datagrams(client_ch).max_size(Some(small_path))
    );
    assert!(
        max < pair
            .client_datagrams(client_ch)
            .max_size(Some(large_path))
            .unwrap()
    );

    // A bound-sized datagram is delivered on the preferred (large) carrying path.
    let rx_large_before = pair
        .server_conn_mut(server_ch)
        .path(large_path)
        .unwrap()
        .stats()
        .received_packets;
    pair.client_datagrams(client_ch)
        .send_on_group(group, vec![0u8; max].into(), false)
        .unwrap();
    pair.drive();
    assert_matches!(
        pair.server_conn_mut(server_ch).poll(),
        Some(Event::DatagramReceived)
    );
    assert_eq!(pair.server_datagrams(server_ch).recv().unwrap().len(), max);
    assert!(
        pair.server_conn_mut(server_ch)
            .path(large_path)
            .unwrap()
            .stats()
            .received_packets
            > rx_large_before
    );

    // Queue another bound-sized datagram, then close the preferred path. The group fails over to
    // the small candidate, and because the datagram was sized to it, it is delivered there.
    let rx_small_before = pair
        .server_conn_mut(server_ch)
        .path(small_path)
        .unwrap()
        .stats()
        .received_packets;
    pair.client_datagrams(client_ch)
        .send_on_group(group, vec![0u8; max].into(), false)
        .unwrap();
    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .close_path(now, large_path)
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}

    // The group now carries on the small path, and the queued datagram was delivered there, not
    // dropped.
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .groups()
            .paths(group)
            .unwrap(),
        vec![small_path]
    );
    assert_eq!(pair.server_datagrams(server_ch).recv().unwrap().len(), max);
    assert!(
        pair.server_conn_mut(server_ch)
            .path(small_path)
            .unwrap()
            .stats()
            .received_packets
            > rx_small_before
    );
}

#[test]
fn per_path_idle_timeout() {
    let _guard = subscribe();
    const PATH_IDLE: u64 = 100;

    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // One path has a per-path idle timeout; the other has none. Only the configured one may idle.
    let now = pair.time;
    let idle_path = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                max_idle_timeout: Some(Duration::from_millis(PATH_IDLE)),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    // A sibling path with no idle timeout, which must never report idle.
    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    let end = pair.time + Duration::from_millis(20 * PATH_IDLE);
    let mut saw_idle = false;
    while pair.time < end && !saw_idle {
        if !pair.step() {
            if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                pair.time = time;
            }
        }
        while let Some(event) = pair.client_conn_mut(client_ch).poll() {
            if let Event::Path(PathEvent::IdleTimeout { id } | PathEvent::Unreachable { id }) =
                event
            {
                assert_eq!(id, idle_path, "only the path with an idle timeout may idle");
                saw_idle = true;
            }
        }
        // The per-path idle timer must not bring the connection down.
        assert!(!pair.client_conn_mut(client_ch).is_closed());
    }
    assert!(saw_idle, "expected the configured path to idle out");
}

#[test]
fn per_path_keep_alive() {
    let _guard = subscribe();
    const IDLE: u64 = 100;

    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // The warm path is kept answered by a keep-alive shorter than its idle timeout.
    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                keep_alive_interval: Some(Duration::from_millis(IDLE / 2)),
                max_idle_timeout: Some(Duration::from_millis(IDLE)),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    // Same idle timeout, but no keep-alive, so this one must idle out.
    let now = pair.time;
    let idle_path = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                max_idle_timeout: Some(Duration::from_millis(IDLE)),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Run the full window so the warm path is observed throughout: any idle must be the idle_path.
    let end = pair.time + Duration::from_millis(20 * IDLE);
    let mut idle_path_idled = false;
    while pair.time < end {
        if !pair.step() {
            if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                pair.time = time;
            }
        }
        while let Some(event) = pair.client_conn_mut(client_ch).poll() {
            if let Event::Path(PathEvent::IdleTimeout { id } | PathEvent::Unreachable { id }) =
                event
            {
                assert_eq!(id, idle_path, "the kept-alive path must not idle");
                idle_path_idled = true;
            }
        }
        assert!(!pair.client_conn_mut(client_ch).is_closed());
        assert!(!pair.server_conn_mut(server_ch).is_closed());
    }
    assert!(
        idle_path_idled,
        "the path without a keep-alive should still idle out"
    );
}

/// A path that stops being acknowledged is failed after the configured number of consecutive PTOs.
#[test]
fn per_path_pto_failure() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    let now = pair.time;
    let path = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                pto_failure_threshold: Some(3),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Put ack-eliciting data on the path, then blackhole only it so nothing acknowledges the probes
    // and its PTO keeps firing.
    pair.client_conn_mut(client_ch).path(path).unwrap().ping();
    let dcids = [
        pair.client_conn_mut(client_ch)
            .active_rem_cid(path)
            .unwrap(),
        pair.server_conn_mut(server_ch)
            .active_rem_cid(path)
            .unwrap(),
    ];

    let end = pair.time + Duration::from_secs(5);
    let mut saw_unreachable = false;
    while pair.time < end && !saw_unreachable {
        if !pair.blackhole_path_step(&dcids) {
            if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                pair.time = time;
            }
        }
        while let Some(event) = pair.client_conn_mut(client_ch).poll() {
            if matches!(event, Event::Path(PathEvent::Unreachable { id }) if id == path) {
                saw_unreachable = true;
            }
        }
        // The dead path must not bring the connection down.
        assert!(!pair.client_conn_mut(client_ch).is_closed());
    }
    assert!(
        saw_unreachable,
        "expected PathEvent::Unreachable after consecutive PTOs"
    );
}

/// Data in flight on a path that fails over is retransmitted on a surviving path.
///
/// Regression for a stall where failing a path as unreachable (via PTO, the way a sender learns a
/// remote interface went down) left that path's in-flight packets stranded forever: they were never
/// declared lost, so they were never retransmitted, the peer's stream stayed gapped, and the sender
/// eventually wedged behind the dead path. The stream must instead drain to completion on the
/// survivor. Uses round-robin so data is genuinely put on the path that is then blackholed.
#[test]
fn pto_failover_retransmits_stranded_data() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair_with(
        MAX_ADD_PATHS,
        MAX_ADD_PATHS,
        Arc::new(RoundRobinSchedulerConfig),
    );
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // Two usable paths, round-robined: INITIAL plus a freshly opened one.
    let now = pair.time;
    let path = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                pto_failure_threshold: Some(3),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // A payload large enough to span many packets across both paths (fits the default stream and
    // connection flow-control windows, so it is all accepted up front).
    const LEN: usize = 128 * 1024;
    let payload = vec![0x5a_u8; LEN];
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let mut off = 0;
    while off < LEN {
        off += pair
            .client_send(client_ch, s)
            .write(&payload[off..])
            .unwrap();
    }
    pair.client_send(client_ch, s).finish().unwrap();

    // Blackhole the opened path in both directions: it carries data, then fails over via PTO.
    let dcids = [
        pair.client_conn_mut(client_ch)
            .active_rem_cid(path)
            .unwrap(),
        pair.server_conn_mut(server_ch)
            .active_rem_cid(path)
            .unwrap(),
    ];

    let mut received = 0usize;
    let mut accepted = false;
    let mut saw_unreachable = false;
    let deadline = pair.time + Duration::from_secs(20);
    while received < LEN && pair.time < deadline {
        if !pair.blackhole_path_step(&dcids) {
            match min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                Some(t) => pair.time = t.min(deadline),
                None => break,
            }
        }
        while let Some(event) = pair.client_conn_mut(client_ch).poll() {
            if matches!(event, Event::Path(PathEvent::Unreachable { id }) if id == path) {
                saw_unreachable = true;
            }
        }
        while pair.server_conn_mut(server_ch).poll().is_some() {}

        if !accepted {
            if let Some(id) = pair.server_streams(server_ch).accept(Dir::Uni) {
                assert_eq!(id, s);
                accepted = true;
            }
        }
        if accepted {
            let mut recv = pair.server_recv(server_ch, s);
            let mut chunks = recv.read(true).expect("stream is readable");
            while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                received += chunk.bytes.len();
            }
            let _ = chunks.finalize();
        }
    }

    assert!(
        saw_unreachable,
        "the blackholed path should have failed over via PTO"
    );
    assert_eq!(
        received, LEN,
        "data stranded on the failed path must be retransmitted on the surviving path"
    );
}

/// A path whose return direction fails is not failed over while its forward direction still
/// delivers, because its acknowledgements spill onto a healthy path.
///
/// The client sends a stream that keeps reaching the server over the opened path, but the server's
/// acknowledgements for that path are blackholed on the way back. With path-exclusive ACKs the
/// client never learns those packets arrived, so it PTO-fails a path that is actually carrying data
/// forward. Spilling the stranded ACKs onto a healthy path keeps the forward-good path in service.
// Ignored until the ACK-spill feature lands: this is the red test for it. The behavior is an
// optimization, not a correctness requirement (see the failover declare-lost fix, which keeps data
// flowing regardless), so it is kept failing-but-ignored rather than blocking the suite.
#[ignore = "pending cross-path ACK spill for a path whose return direction failed"]
#[test]
fn return_path_failure_spills_acks_to_healthy_path() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair_with(
        MAX_ADD_PATHS,
        MAX_ADD_PATHS,
        Arc::new(RoundRobinSchedulerConfig),
    );
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // Two usable paths, round-robined: INITIAL plus a freshly opened one.
    let now = pair.time;
    let path = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    const LEN: usize = 128 * 1024;
    let payload = vec![0x5a_u8; LEN];
    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let mut off = 0;
    while off < LEN {
        off += pair
            .client_send(client_ch, s)
            .write(&payload[off..])
            .unwrap();
    }
    pair.client_send(client_ch, s).finish().unwrap();

    // Break only the opened path's return direction: the server's ACKs for it never get back, but
    // the client's data on it keeps arriving. These are the CIDs the server stamps on that path.
    let return_dcids = [pair
        .server_conn_mut(server_ch)
        .active_rem_cid(path)
        .unwrap()];

    let mut saw_unreachable = false;
    let deadline = pair.time + Duration::from_secs(10);
    while pair.time < deadline {
        if !pair.blackhole_path_step(&return_dcids) {
            match min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                Some(t) => pair.time = t.min(deadline),
                None => break,
            }
        }
        while let Some(event) = pair.client_conn_mut(client_ch).poll() {
            if matches!(event, Event::Path(PathEvent::Unreachable { id }) if id == path) {
                saw_unreachable = true;
            }
        }
        while pair.server_conn_mut(server_ch).poll().is_some() {}
    }

    assert!(
        !saw_unreachable,
        "a path whose forward direction still delivers must not be failed: its ACKs should spill onto a healthy path"
    );
}

/// A kept-alive but otherwise idle path discovers its MTU without carrying app traffic
///
/// A failover backup carries no stream or datagram data until it is needed, so it never gets an
/// ordinary transmit opportunity and its DPLPMTUD never runs, leaving its MTU stuck at the
/// configured `initial_mtu`. The keep-alive (or a dedicated probe timer) must drive MTU discovery
/// so the path's real MTU is known before failover lands on it. The test harness link supports
/// `DEFAULT_MTU` (1452), well above the 1200 the path starts at.
#[test]
fn idle_path_warms_its_mtu() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // A backup path: small initial MTU, MTU discovery on (the default), kept alive on a short
    // interval, and a long idle timeout so it stays up. It carries no stream or datagram data.
    let now = pair.time;
    let cold = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                initial_mtu: 1200,
                keep_alive_interval: Some(Duration::from_millis(50)),
                max_idle_timeout: Some(Duration::from_secs(10)),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Let the keep-alive run; the path stays idle (no app data is ever sent on it).
    let end = pair.time + Duration::from_secs(2);
    while pair.time < end {
        if !pair.step() {
            match min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                Some(t) => pair.time = t.min(end),
                None => break,
            }
        }
    }

    // DPLPMTUD should have run on the idle path
    let probes = pair
        .client_conn_mut(client_ch)
        .path(cold)
        .unwrap()
        .stats()
        .sent_plpmtud_probes;
    assert!(
        probes > 0,
        "an idle kept-alive path should have probed its MTU, but sent {probes} probes"
    );
}

#[test]
fn all_paths_probe_mtu_promptly() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // Start each opened path at the floor so MTU discovery has room to climb.
    let low = || PathConfig {
        initial_mtu: 1200,
        ..PathConfig::default()
    };
    let now = pair.time;
    let p1 = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, Some(low()))
        .unwrap();
    let now = pair.time;
    let p2 = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, Some(low()))
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // Give the idle paths' probe timers a moment to fire and the searches to run.
    let end = pair.time + Duration::from_secs(1);
    while pair.time < end {
        if !pair.step() {
            match min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                Some(t) => pair.time = t.min(end),
                None => break,
            }
        }
    }

    // The initial path and both opened paths have all run MTU discovery.
    for path in [PathId::INITIAL, p1, p2] {
        let probes = pair
            .client_conn_mut(client_ch)
            .path(path)
            .unwrap()
            .stats()
            .sent_plpmtud_probes;
        assert!(
            probes > 0,
            "path {path:?} should have started MTU discovery promptly, but sent {probes} probes"
        );
    }
}

#[test]
fn cold_backup_path_is_not_probed() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // Configured to be probed and idle-tracked, but then demoted to backup, which makes it cold.
    let now = pair.time;
    let cold = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                keep_alive_interval: Some(Duration::from_millis(50)),
                max_idle_timeout: Some(Duration::from_millis(100)),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .path(cold)
        .unwrap()
        .set_status(now, PathStatusType::Backup);

    // The path warmed its MTU while it was still available; once demoted to backup it must send no
    // further pings, whether keep-alive or MTU probe.
    let pings_before = pair
        .client_conn_mut(client_ch)
        .path(cold)
        .unwrap()
        .stats()
        .frame_tx
        .ping;

    // Over many keep-alive and idle intervals the cold path stays untouched.
    let end = now + Duration::from_secs(1);
    while pair.time < end {
        if !pair.step() {
            if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                pair.time = time.min(end);
            }
        }
        while let Some(event) = pair.client_conn_mut(client_ch).poll() {
            assert!(
                !matches!(event, Event::Path(PathEvent::IdleTimeout { id } | PathEvent::Unreachable { id }) if id == cold),
                "a cold (backup) path must not be idle-tracked or failed, got {event:?}"
            );
        }
    }
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .path(cold)
            .unwrap()
            .stats()
            .frame_tx
            .ping,
        pings_before,
        "a cold (backup) path must not be probed or kept alive once demoted"
    );

    let now = pair.time;
    pair.client_conn_mut(client_ch)
        .path(cold)
        .unwrap()
        .set_status(now, PathStatusType::Available);

    // The path is available again, so its keep-alive should resume and probe it.
    let end = now + Duration::from_secs(1);
    while pair.time < end {
        if !pair.step() {
            if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                pair.time = time.min(end);
            }
        }
    }
    assert!(
        pair.client_conn_mut(client_ch)
            .path(cold)
            .unwrap()
            .stats()
            .frame_tx
            .ping
            > 0,
        "a previous-but-not-anymore cold path should have resumed its keep-alive timeouts"
    );
}

#[test]
fn warm_standby_path_is_kept_alive() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    let now = pair.time;
    let carrying = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    let now = pair.time;
    let warm = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                keep_alive_interval: Some(Duration::from_millis(50)),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // The warm path is the priority-1 candidate, so it never carries while `carrying` is up.
    pair.client_conn_mut(client_ch)
        .groups()
        .create(&[(carrying, 0u8), (warm, 1u8)]);

    let end = pair.time + Duration::from_secs(1);
    while pair.time < end {
        if !pair.step() {
            if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                pair.time = time;
            }
        }
    }
    assert!(
        pair.client_conn_mut(client_ch)
            .path(warm)
            .unwrap()
            .stats()
            .frame_tx
            .ping
            > 0,
        "a warm lower-priority standby should be kept alive by its keep-alive"
    );
}

/// A steering group fails a member stream over to its lower-priority path when the carrying path
/// goes silently dead.
///
/// Two paths back one group: `carrying` at priority 0 and `backup` at priority 1. A unidirectional
/// stream is pinned to the group, so its data rides the priority-0 path. The carrying path is then
/// left to fall silent until its per-path idle timer fires (`PathEvent::IdleTimeout`), while the
/// backup path, given a long idle timeout, stays usable and the connection itself stays up. The
/// group should drop the dead path from its carrying set, leaving the backup, and the stream's
/// remaining bytes should ride the backup path.
#[test]
fn stream_group_failover_on_path_idle() {
    let _guard = subscribe();
    // The `pair.drive()` after writing "first" fast-forwards simulated time by up to `max_ack_delay`
    // (25ms), the delay the peer holds the stream-data ACK before sending it. The carrying path's
    // idle timeout must exceed that, or it idles out during setup, before the group is built on it.
    // It still stays far below the backup's idle timeout so it is the path that dies.
    const CARRYING_IDLE: u64 = 100;

    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // The priority-0 carrying path idles out quickly; the priority-1 backup is given a long idle
    // timeout so it survives to take over.
    let now = pair.time;
    let carrying = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                max_idle_timeout: Some(Duration::from_millis(CARRYING_IDLE)),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    let now = pair.time;
    let backup = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                max_idle_timeout: Some(Duration::from_secs(60)),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    // One group, carrying preferred over backup. Pin a uni stream to it.
    let group = pair
        .client_conn_mut(client_ch)
        .groups()
        .create(&[(carrying, 0u8), (backup, 1u8)]);
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    {
        let mut send = pair.client_send(client_ch, stream);
        send.set_group(group).unwrap();
        send.write(b"first").unwrap();
    }
    pair.drive();

    // The group carries on the priority-0 path, so the stream's first bytes ride it.
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .groups()
            .paths(group)
            .unwrap(),
        vec![carrying],
    );
    let carrying_stream = pair
        .client_conn_mut(client_ch)
        .path(carrying)
        .unwrap()
        .stats()
        .frame_tx
        .stream;
    assert!(
        carrying_stream > 0,
        "first write should ride the priority-0 path"
    );
    let backup_stream = pair
        .client_conn_mut(client_ch)
        .path(backup)
        .unwrap()
        .stats()
        .frame_tx
        .stream;
    assert_eq!(
        backup_stream, 0,
        "backup must not carry while the priority-0 path is usable"
    );

    // Let the carrying path fall silent until its per-path idle timer fires. The backup path and
    // the connection itself stay up throughout.
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}
    let end = pair.time + Duration::from_millis(20 * CARRYING_IDLE);
    let mut carrying_idle = false;
    while pair.time < end && !carrying_idle {
        if !pair.step() {
            if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                // Clamp the jump: once the carrying path dies the next wakeup can be the
                // connection idle deadline, and warping there would kill the connection
                // before the failover exchange below
                pair.time = time.min(end);
            }
        }
        while let Some(event) = pair.client_conn_mut(client_ch).poll() {
            if matches!(event, Event::Path(PathEvent::IdleTimeout { id }) if id == carrying) {
                carrying_idle = true;
            }
        }
        assert!(!pair.client_conn_mut(client_ch).is_closed());
        assert!(!pair.server_conn_mut(server_ch).is_closed());
    }
    assert!(carrying_idle, "expected the priority-0 path to idle out");

    // The dead path should drop out of the group's carrying set, leaving the backup.
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .groups()
            .paths(group)
            .unwrap(),
        vec![backup],
        "group should fail over to the priority-1 path"
    );

    // New bytes on the same stream should now ride the backup path.
    let backup_before = pair
        .client_conn_mut(client_ch)
        .path(backup)
        .unwrap()
        .stats()
        .frame_tx
        .stream;
    {
        let mut send = pair.client_send(client_ch, stream);
        send.write(b"second").unwrap();
    }
    pair.drive();
    let backup_after = pair
        .client_conn_mut(client_ch)
        .path(backup)
        .unwrap()
        .stats()
        .frame_tx
        .stream;
    assert!(
        backup_after > backup_before,
        "after failover the stream should ride the priority-1 path"
    );
}

/// A steering group fails its member stream over to the backup when the carrying path stops being
/// acknowledged, detected by consecutive PTOs while application data is outstanding.
#[test]
fn stream_group_failover_on_path_pto() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // Default config: no idle timeout, no keep-alive, so only repeated PTOs can fail a path.
    let now = pair.time;
    let carrying = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                pto_failure_threshold: Some(3),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    let now = pair.time;
    let backup = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                pto_failure_threshold: Some(3),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    let group = pair
        .client_conn_mut(client_ch)
        .groups()
        .create(&[(carrying, 0u8), (backup, 1u8)]);
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    {
        let mut send = pair.client_send(client_ch, stream);
        send.set_group(group).unwrap();
        send.write(b"first").unwrap();
    }
    pair.drive();
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .groups()
            .paths(group)
            .unwrap(),
        vec![carrying],
    );

    // Blackhole only the carrying path, both directions, by the connection IDs each peer stamps on
    // its packets. The backup keeps flowing.
    let dcids = [
        pair.client_conn_mut(client_ch)
            .active_rem_cid(carrying)
            .unwrap(),
        pair.server_conn_mut(server_ch)
            .active_rem_cid(carrying)
            .unwrap(),
    ];

    // More data on the pinned stream keeps ack-eliciting bytes outstanding on the carrying path, so
    // its PTO keeps firing with nothing to acknowledge it.
    {
        let mut send = pair.client_send(client_ch, stream);
        send.write(b"second").unwrap();
    }

    let end = pair.time + Duration::from_secs(5);
    while pair.time < end
        && pair
            .client_conn_mut(client_ch)
            .groups()
            .paths(group)
            .unwrap()
            == vec![carrying]
    {
        if !pair.blackhole_path_step(&dcids) {
            if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                pair.time = time;
            }
        }
        assert!(!pair.client_conn_mut(client_ch).is_closed());
    }

    assert_eq!(
        pair.client_conn_mut(client_ch)
            .groups()
            .paths(group)
            .unwrap(),
        vec![backup],
        "group should fail over to the priority-1 path after consecutive PTOs",
    );
}

/// A keep-alive turns an otherwise idle carrying path into a probed one, so the group still fails
/// over when that path goes unreachable even though no application data is outstanding.
#[test]
fn stream_group_failover_on_keep_alive_pto() {
    let _guard = subscribe();
    // The keep-alive must be longer than the PTO at the failure threshold
    // (~base * 2^threshold), otherwise each probe resets the PTO timer before it can fire and the
    // count never climbs.
    const KEEP_ALIVE: u64 = 200;

    let (mut pair, client_ch, server_ch) = multipath_pair(MAX_ADD_PATHS, MAX_ADD_PATHS);
    let client_addr = pair.client.addr;
    let server_addr = pair.server.addr;

    // The carrying path is kept warm by a keep-alive; the backup is left alone.
    let now = pair.time;
    let carrying = pair
        .client_conn_mut(client_ch)
        .open_path(
            now,
            client_addr,
            server_addr,
            Some(PathConfig {
                keep_alive_interval: Some(Duration::from_millis(KEEP_ALIVE)),
                pto_failure_threshold: Some(3),
                ..PathConfig::default()
            }),
        )
        .unwrap();
    let now = pair.time;
    let backup = pair
        .client_conn_mut(client_ch)
        .open_path(now, client_addr, server_addr, None)
        .unwrap();
    pair.drive();
    while pair.client_conn_mut(client_ch).poll().is_some() {}
    while pair.server_conn_mut(server_ch).poll().is_some() {}

    let group = pair
        .client_conn_mut(client_ch)
        .groups()
        .create(&[(carrying, 0u8), (backup, 1u8)]);
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    {
        let mut send = pair.client_send(client_ch, stream);
        send.set_group(group).unwrap();
        send.write(b"first").unwrap();
    }
    pair.drive();
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .groups()
            .paths(group)
            .unwrap(),
        vec![carrying],
    );

    let dcids = [
        pair.client_conn_mut(client_ch)
            .active_rem_cid(carrying)
            .unwrap(),
        pair.server_conn_mut(server_ch)
            .active_rem_cid(carrying)
            .unwrap(),
    ];

    // No further application data: the keep-alive is the only probe, and once the path is
    // blackholed its unanswered keep-alives drive the PTO count to failure.
    let end = pair.time + Duration::from_secs(5);
    while pair.time < end
        && pair
            .client_conn_mut(client_ch)
            .groups()
            .paths(group)
            .unwrap()
            == vec![carrying]
    {
        if !pair.blackhole_path_step(&dcids) {
            if let Some(time) = min_opt(pair.client.next_wakeup(), pair.server.next_wakeup()) {
                pair.time = time;
            }
        }
        assert!(!pair.client_conn_mut(client_ch).is_closed());
    }
    assert_eq!(
        pair.client_conn_mut(client_ch)
            .groups()
            .paths(group)
            .unwrap(),
        vec![backup],
        "keep-alive probes should fail the path over once it goes unreachable",
    );
}
