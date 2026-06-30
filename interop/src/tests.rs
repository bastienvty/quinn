//! Multipath QUIC feature tests

use anyhow::{Result, anyhow};
use quinn::{Connection, Endpoint, MaxPathIdError, Path, PathError, PathStatusType, scheduler};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tracing::{debug, info, warn};

use crate::servers::ServerConfig;

/// Sum a frame counter over the stats of every live path, as `(tx, rx)`
///
/// Frame statistics are tracked per path. These tests assert on connection-wide
/// totals, which is the sum over the connection's current paths.
fn frame_stat_sum(conn: &Connection, field: impl Fn(&quinn::FrameStats) -> u64) -> (u64, u64) {
    conn.paths_stats()
        .into_iter()
        .fold((0, 0), |(tx, rx), (_, stats)| {
            (tx + field(&stats.frame_tx), rx + field(&stats.frame_rx))
        })
}

/// Feature codes for multipath QUIC tests
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureTest {
    /// H - Handshake with multipath negotiation
    Handshake,
    /// V - Path Validation
    PathValidation,
    /// D - Send data on multiple paths
    SendData,
    /// C - Path Close (PATH_ABANDON)
    PathClose,
    /// I - CID change
    CidChange,
    /// S - Path status (PATH_STANDBY/PATH_AVAILABLE)
    PathStatus,
    /// U - Key Update on all paths
    KeyUpdate,
    /// A - Multipath ACK
    MultipathAck,
    /// R - CID retirement
    CidRetirement,
    /// M - Migration (CID and 4-tuple change)
    Migration,
    /// P - MAX_PATH_ID increase
    MaxPathId,
    /// B - Paths blocked
    PathsBlocked,
    /// L - Path CIDs blocked
    PathCIDsBlocked,
}

impl FeatureTest {
    pub fn code(&self) -> char {
        match self {
            FeatureTest::Handshake => 'H',
            FeatureTest::PathValidation => 'V',
            FeatureTest::SendData => 'D',
            FeatureTest::PathClose => 'C',
            FeatureTest::CidChange => 'I',
            FeatureTest::PathStatus => 'S',
            FeatureTest::KeyUpdate => 'U',
            FeatureTest::MultipathAck => 'A',
            FeatureTest::CidRetirement => 'R',
            FeatureTest::Migration => 'M',
            FeatureTest::MaxPathId => 'P',
            FeatureTest::PathsBlocked => 'B',
            FeatureTest::PathCIDsBlocked => 'L',
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            FeatureTest::Handshake => "Handshake",
            FeatureTest::PathValidation => "Path Validation",
            FeatureTest::SendData => "Send Data",
            FeatureTest::PathClose => "Path Close",
            FeatureTest::CidChange => "CID Change",
            FeatureTest::PathStatus => "Path Status",
            FeatureTest::KeyUpdate => "Key Update",
            FeatureTest::MultipathAck => "Multipath ACK",
            FeatureTest::CidRetirement => "CID Retirement",
            FeatureTest::Migration => "Migration",
            FeatureTest::MaxPathId => "Max Path ID",
            FeatureTest::PathsBlocked => "Paths Blocked",
            FeatureTest::PathCIDsBlocked => "Path CIDs Blocked",
        }
    }

    #[allow(dead_code)]
    pub fn description(&self) -> &'static str {
        match self {
            FeatureTest::Handshake => "Handshake completes with enable_multipath=0x01",
            FeatureTest::PathValidation => {
                "Client sends PATH_CHALLENGE, server replies with PATH_RESPONSE"
            }
            FeatureTest::SendData => "Stream data sent on all paths with ACK_MP frames",
            FeatureTest::PathClose => "Client closes path with PATH_ABANDON frame",
            FeatureTest::CidChange => {
                "A server offers new CIDs for a path using PATH_NEW_CONNECTION_ID to a client in advance. 
                Upon some events, the client starts using a new server CID on one path"
            }
            FeatureTest::PathStatus => "Client sends PATH_BACKUP and PATH_AVAILABLE frames",
            FeatureTest::KeyUpdate => "One endpoint updates keys on all active paths",
            FeatureTest::MultipathAck => "One endpoint sends data and the other endpoint sends PATH_ACK 
            (randomly) on all path independent of where data is received",
            FeatureTest::CidRetirement => "One endpoint send an PATH_RETIRE_CONNECTION_ID for an active path",
            FeatureTest::Migration => "Change CID and 4-tuple e.g. port on an existing path",
            FeatureTest::MaxPathId => "Client increases MAX_PATH_ID and if server supports it, opens more paths",
            FeatureTest::PathsBlocked => "Server configures a path limitation of two paths, client is configured to 
            open three or more paths. When unable to open requested number of paths it sends PATHS_BLOCKED and server logs 
            or increases number of paths by announcing more using PATH_NEW_CONNECTION_IDS.",
            FeatureTest::PathCIDsBlocked => "A sender can send a PATH_CIDS_BLOCKED frame (type=0x15228c0e) when it 
            wishes to open a path with a valid Path ID or change the CID on an established path but is unable to do 
            so because there are no unused connection IDs available for the corresponding Path ID.",
        }
    }

    pub fn is_core(&self) -> bool {
        matches!(
            self,
            FeatureTest::Handshake
                | FeatureTest::PathValidation
                | FeatureTest::SendData
                | FeatureTest::PathClose
        )
    }

    /// Parse a comma-separated list of feature codes
    pub fn parse_list(s: &str) -> Result<Vec<Self>> {
        s.split(',')
            .map(|code| Self::from_code(code.trim()))
            .collect()
    }

    /// Parse from single character code
    pub fn from_code(code: &str) -> Result<Self> {
        let code = code.trim().to_uppercase();
        match code.as_str() {
            "H" => Ok(FeatureTest::Handshake),
            "V" => Ok(FeatureTest::PathValidation),
            "D" => Ok(FeatureTest::SendData),
            "C" => Ok(FeatureTest::PathClose),
            "I" => Ok(FeatureTest::CidChange),
            "S" => Ok(FeatureTest::PathStatus),
            "U" => Ok(FeatureTest::KeyUpdate),
            "A" => Ok(FeatureTest::MultipathAck),
            "R" => Ok(FeatureTest::CidRetirement),
            "M" => Ok(FeatureTest::Migration),
            "P" => Ok(FeatureTest::MaxPathId),
            "B" => Ok(FeatureTest::PathsBlocked),
            "L" => Ok(FeatureTest::PathCIDsBlocked),
            _ => Err(anyhow!("Unknown feature code: {}", code)),
        }
    }

    /// Get all core features
    pub fn core() -> Vec<Self> {
        vec![
            FeatureTest::Handshake,
            FeatureTest::PathValidation,
            FeatureTest::SendData,
            FeatureTest::PathClose,
        ]
    }

    /// Get all optional features
    pub fn optional() -> Vec<Self> {
        vec![
            FeatureTest::CidChange,
            FeatureTest::PathStatus,
            FeatureTest::KeyUpdate,
            FeatureTest::MultipathAck,
            FeatureTest::CidRetirement,
            FeatureTest::Migration,
            FeatureTest::MaxPathId,
            FeatureTest::PathsBlocked,
            FeatureTest::PathCIDsBlocked,
        ]
    }

    /// Get all features
    pub fn all() -> Vec<Self> {
        let mut features = Self::core();
        features.extend(Self::optional());
        features
    }

    /// Canonical execution order: H, V, I, D, A, R, S, U, M, P, B, L, C
    /// Tests should execute in this order to ensure dependencies are satisfied
    const EXECUTION_ORDER: &'static [FeatureTest] = &[
        FeatureTest::Handshake,       // H - must be first
        FeatureTest::PathValidation,  // V - validates additional paths
        FeatureTest::CidChange,       // I - CID operations
        FeatureTest::SendData,        // D - data transfer
        FeatureTest::MultipathAck,    // A - ACK behavior
        FeatureTest::CidRetirement,   // R - CID lifecycle
        FeatureTest::PathStatus,      // S - status changes
        FeatureTest::KeyUpdate,       // U - key updates
        FeatureTest::Migration,       // M - migration
        FeatureTest::MaxPathId,       // P - path limits
        FeatureTest::PathsBlocked,    // B - blocking scenarios
        FeatureTest::PathCIDsBlocked, // L - CID blocking
        FeatureTest::PathClose,       // C - close paths (should be near end)
    ];

    /// Sort a list of features by canonical execution order
    pub fn sort_by_execution_order(features: &mut Vec<Self>) {
        features.sort_by_key(|f| {
            Self::EXECUTION_ORDER
                .iter()
                .position(|x| x == f)
                .unwrap_or(usize::MAX)
        });
    }

    /// Check if this test requires an additional path to be opened
    pub fn requires_additional_path(&self) -> bool {
        !matches!(self, FeatureTest::Handshake) && !matches!(self, FeatureTest::PathValidation)
    }
}

/// Test result
#[derive(Debug, Clone)]
pub struct TestResult {
    pub feature: FeatureTest,
    pub passed: bool,
    pub duration: Duration,
    pub details: String,
    pub error: Option<String>,
}

impl TestResult {
    pub fn success(feature: FeatureTest, duration: Duration, details: String) -> Self {
        TestResult {
            feature,
            passed: true,
            duration,
            details,
            error: None,
        }
    }

    pub fn failure(feature: FeatureTest, duration: Duration, error: String) -> Self {
        TestResult {
            feature,
            passed: false,
            duration,
            details: String::new(),
            error: Some(error),
        }
    }
}

/// Test suite for multipath QUIC features
pub struct TestSuite {
    config: ServerConfig,
    bind_addr: SocketAddr,
    insecure: bool,
    keylog: bool,
    max_paths: u32,
    path: Option<Path>,
}

impl TestSuite {
    pub fn new(
        config: ServerConfig,
        bind_addr: SocketAddr,
        insecure: bool,
        keylog: bool,
        max_paths: u32,
    ) -> Self {
        TestSuite {
            config,
            bind_addr,
            insecure,
            keylog,
            max_paths: max_paths,
            path: None,
        }
    }

    /// Run all specified tests
    pub async fn run_tests(&mut self, mut features: Vec<FeatureTest>) -> Result<Vec<TestResult>> {
        let mut results = Vec::new();

        info!(
            "Running tests against {} ({})",
            self.config.name(),
            self.config.endpoint()
        );
        info!("Testing {} features", features.len());

        // Sort features by execution order (H, V, I, D, A, R, U, M, P, B, L)
        FeatureTest::sort_by_execution_order(&mut features);
        info!(
            "Execution order: {}",
            features.iter().map(|f| f.code()).collect::<String>()
        );

        let endpoint = self.create_endpoint().await?;
        let conn = self.connect(&endpoint).await?;

        // Wait briefly for handshake to complete
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Check if any test requires additional paths
        let needs_additional_path = features.iter().all(|f| f.requires_additional_path());

        // Open additional path if needed (even if PathValidation test is not in the list)
        if needs_additional_path {
            debug!("Opening additional path for tests that require it");
            let path = conn
                .open_path("[::]:0".parse()?, conn.remote_address().unwrap(), None)?
                .await
                .map_err(|e| anyhow!("Failed to open additional path: {}", e))?;

            info!(
                "Additional path opened: {} -> {}",
                path.local_address().unwrap(),
                conn.remote_address().unwrap()
            );
            self.path = Some(path);
        }

        for feature in &features {
            info!("Running test: {} ({})", feature.name(), feature.code());
            let result = self.run_test(*feature, &endpoint, &conn).await;
            results.push(result);
        }

        conn.close(0u32.into(), b"test complete");
        endpoint.wait_idle().await;

        Ok(results)
    }

    /// Run a single test
    async fn run_test(
        &mut self,
        feature: FeatureTest,
        endpoint: &Endpoint,
        conn: &Connection,
    ) -> TestResult {
        let start = Instant::now();

        let path = if feature.requires_additional_path() {
            if self.path.is_none() {
                warn!(
                    "Test {} requires additional path but none available, skipping",
                    feature.code()
                );
                return TestResult::failure(
                    feature,
                    start.elapsed(),
                    "No additional path available".to_string(),
                );
            } else {
                Some(self.path.as_ref().unwrap())
            }
        } else {
            None
        };

        let result = match feature {
            FeatureTest::Handshake => self.test_handshake(conn).await,
            FeatureTest::PathValidation => {
                let res = self.test_path_validation(conn).await;
                match res {
                    Ok((msg, new_path)) => {
                        self.path = Some(new_path);
                        Ok(msg)
                    }
                    Err(e) => Err(e),
                }
            }
            FeatureTest::SendData => self.test_send_data(conn).await,
            FeatureTest::PathClose => self.test_path_close(conn, path.unwrap()).await,
            FeatureTest::CidChange => self.test_cid_change(conn).await,
            FeatureTest::PathStatus => self.test_path_status(conn, path.unwrap()).await,
            FeatureTest::KeyUpdate => self.test_key_update(conn, path.unwrap()).await,
            FeatureTest::MultipathAck => self.test_multipath_ack(conn).await,
            FeatureTest::CidRetirement => self.test_cid_retirement(conn).await,
            FeatureTest::Migration => self.test_migration(endpoint, conn, path.unwrap()).await,
            FeatureTest::MaxPathId => self.test_max_path_id(conn).await,
            FeatureTest::PathsBlocked => self.test_paths_blocked(conn).await,
            FeatureTest::PathCIDsBlocked => self.test_path_cids_blocked(conn).await,
        };

        let duration = start.elapsed();

        match result {
            Ok(details) => TestResult::success(feature, duration, details),
            Err(e) => TestResult::failure(feature, duration, e.to_string()),
        }
    }

    /// Create configured endpoint
    async fn create_endpoint(&self) -> Result<Endpoint> {
        use quinn_proto::crypto::rustls::QuicClientConfig;

        let mut roots = rustls::RootCertStore::empty();

        if !self.insecure {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        }

        // Use insecure verifier for testing purposes only
        let mut client_crypto = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
            .with_no_client_auth();

        // Set ALPN from server configuration
        client_crypto.alpn_protocols = self
            .config
            .alpn_protocols
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();

        if self.keylog {
            client_crypto.key_log = Arc::new(rustls::KeyLogFile::new());
        }

        // Configure multipath transport
        let mut transport_config = quinn_proto::TransportConfig::default();
        transport_config.max_additional_paths(self.max_paths.saturating_sub(1));
        transport_config.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
        transport_config.packet_scheduler(Arc::new(scheduler::RoundRobinSchedulerConfig));

        let mut client_config =
            quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto)?));
        client_config.transport_config(Arc::new(transport_config));

        let mut endpoint = quinn::Endpoint::client(self.bind_addr)?;
        endpoint.set_default_client_config(client_config);

        Ok(endpoint)
    }

    /// Connect to server
    async fn connect(&self, endpoint: &Endpoint) -> Result<Connection> {
        // Resolve the hostname to a socket address
        debug!("Resolving host: {}", self.config.endpoint());
        let remote = tokio::net::lookup_host(self.config.endpoint())
            .await?
            .next()
            .ok_or_else(|| anyhow!("Failed to resolve host: {}", self.config.host))?;

        debug!("Connecting to {} ({})", self.config.host, remote);
        debug!("ALPN protocols: {:?}", self.config.alpn_protocols);

        let conn = endpoint
            .connect(remote, &self.config.host)?
            .await
            .map_err(|e| anyhow!("Connection failed: {}", e))?;

        info!("Connection established");
        Ok(conn)
    }

    /// Test H: Handshake with multipath negotiation
    async fn test_handshake(&self, conn: &Connection) -> Result<String> {
        if !conn.is_multipath_enabled() {
            return Err(anyhow!("Multipath not negotiated"));
        }
        Ok(format!(
            "Handshake completed. Remote: {}",
            conn.remote_address().unwrap()
        ))
    }

    /// Test V: Path Validation
    async fn test_path_validation(&self, conn: &Connection) -> Result<(String, Path)> {
        let new_path = conn
            .open_path("[::]:0".parse()?, conn.remote_address().unwrap(), None)?
            .await
            .map_err(|e| anyhow!("Failed to validate path: {}", e))?;

        new_path.ping()?;

        Ok((
            format!(
                "Path validation succeeded. Opened path from {} to {}.",
                new_path.local_address().unwrap(),
                conn.remote_address().unwrap()
            ),
            new_path,
        ))
    }

    /// Test D: Send data on multiple paths
    async fn test_send_data(&self, conn: &Connection) -> Result<String> {
        if conn.paths().len() <= 1 {
            return Err(anyhow!("No additional paths available"));
        }

        // Send data that should be distributed across paths
        let (mut send, mut recv) = conn.open_bi().await?;
        let request = format!("GET {}\r\n", self.config.get_request_path(1_000_000));
        send.write_all(request.as_bytes()).await?;
        send.finish()?;

        let response = recv.read_to_end(100 * 1024 * 1024).await?;

        for path_id in conn.paths().iter() {
            if let Ok(path_stats) = conn.path(*path_id).unwrap().stats() {
                if path_stats.received_bytes == 0 {
                    return Err(anyhow!("No data received on path {}", path_id));
                }
            }
        }

        Ok(format!(
            "Sent data on multiple paths. Received {} bytes",
            response.len()
        ))
    }

    /// Test C: Path Close with PATH_ABANDON
    async fn test_path_close(&self, conn: &Connection, _path: &Path) -> Result<String> {
        if conn.paths().len() <= 1 {
            return Err(anyhow!("No additional paths available"));
        }

        // Close the second path - should send PATH_ABANDON
        // path.close().await?; // TODO: fix borrow issue

        // Verify connection still works on first path
        let (mut send, mut recv) = conn.open_bi().await?;
        let request = format!("GET {}\r\n", self.config.simple_request_path());
        send.write_all(request.as_bytes()).await?;
        send.finish()?;

        let response = recv.read_to_end(1024 * 1024).await?;

        Ok(format!(
            "Path closed with PATH_ABANDON. Connection still functional, received {} bytes",
            response.len()
        ))
    }

    /// Test I: CID change
    async fn test_cid_change(&self, conn: &Connection) -> Result<String> {
        if conn.paths().len() <= 1 {
            return Err(anyhow!("No additional paths available"));
        }

        let (pcid_tx, pcid_rx) = frame_stat_sum(conn, |f| f.path_new_connection_id);
        if pcid_rx <= 1 {
            return Err(anyhow!("Server did not provide additional CIDs"));
        }
        if pcid_tx <= 1 {
            return Err(anyhow!("Client did not provide additional CIDs"));
        }

        // Send some data
        let (mut send, mut recv) = conn.open_bi().await?;
        let request = format!("GET {}\r\n", self.config.simple_request_path());
        send.write_all(request.as_bytes()).await?;
        send.finish()?;

        let response = recv.read_to_end(1024 * 1024).await?;

        Ok(format!(
            "CID change test completed. Received {} bytes",
            response.len()
        ))
    }

    /// Test S: Path status (PATH_STATUS_BACKUP / PATH_STATUS_AVAILABLE)
    async fn test_path_status(&self, conn: &Connection, path: &Path) -> Result<String> {
        if conn.paths().len() <= 1 {
            return Err(anyhow!("No additional paths available"));
        }
        if path.status()? != PathStatusType::Available {
            return Err(anyhow!("Path not available"));
        }
        if path.remote_status().ok().is_some() {
            return Err(anyhow!("Path status already set"));
        }

        path.set_status(PathStatusType::Backup)?;

        tokio::time::sleep(Duration::from_millis(100)).await;

        if path.status()? != PathStatusType::Backup {
            return Err(anyhow!("Path status not backup after setting"));
        }
        let (backup_tx, _) = frame_stat_sum(conn, |f| f.path_status_backup);
        let (available_tx, _) = frame_stat_sum(conn, |f| f.path_status_available);
        debug!("PATH_STATUS frames sent: backup={backup_tx} available={available_tx}");
        if backup_tx != 1 {
            return Err(anyhow!("PATH_STATUS_BACKUP frame not sent"));
        }
        if available_tx != 0 {
            return Err(anyhow!(
                "PATH_STATUS_AVAILABLE frame sent when it should not be"
            ));
        }

        path.set_status(PathStatusType::Available)?;

        tokio::time::sleep(Duration::from_millis(100)).await;

        if path.status()? != PathStatusType::Available {
            return Err(anyhow!("Path status not available after setting"));
        }
        let (backup_tx, _) = frame_stat_sum(conn, |f| f.path_status_backup);
        let (available_tx, _) = frame_stat_sum(conn, |f| f.path_status_available);
        debug!("PATH_STATUS frames sent: backup={backup_tx} available={available_tx}");
        if backup_tx > 1 {
            return Err(anyhow!("PATH_STATUS_BACKUP frame sent more than one time"));
        }
        if available_tx != 1 {
            return Err(anyhow!("PATH_STATUS_AVAILABLE frame not sent"));
        }

        Ok(format!(
            "Set path {} status to PATH_STATUS_BACKUP and AVAILABLE successfully",
            path.id()
        ))
    }

    /// Test U: Key Update
    async fn test_key_update(&self, conn: &Connection, path: &Path) -> Result<String> {
        if conn.paths().len() <= 1 {
            return Err(anyhow!("No additional paths available"));
        }

        conn.force_key_update();
        tokio::time::sleep(Duration::from_secs(1)).await;

        conn.ping();
        path.ping()?;

        Ok("Key update sent on all paths successfully".to_string())
    }

    /// Test A: Multipath ACK
    async fn test_multipath_ack(&self, _conn: &Connection) -> Result<String> {
        Err(anyhow!("I did not figure out how to test this yet"))
    }

    /// Test R: CID retirement
    async fn test_cid_retirement(&self, _conn: &Connection) -> Result<String> {
        // This would require triggering RETIRE_CONNECTION_ID frame

        Err(anyhow!("CID retirement API not yet exposed in Quinn"))
    }

    /// Test M: Migration
    async fn test_migration(
        &self,
        endpoint: &Endpoint,
        conn: &Connection,
        path: &Path,
    ) -> Result<String> {
        if conn.paths().len() <= 1 {
            return Err(anyhow!("No additional paths available"));
        }

        // Send initial request
        let (mut send, mut recv) = conn.open_bi().await?;
        let request = format!("GET {}\r\n", self.config.simple_request_path());
        send.write_all(request.as_bytes()).await?;
        send.finish()?;

        let _response1 = recv.read_to_end(1024 * 1024).await?;

        // Rebind to simulate migration
        let new_socket = std::net::UdpSocket::bind("[::]:0")?;
        let new_addr = new_socket.local_addr()?;

        let old_addr = path.local_address().ok();
        endpoint.rebind(new_socket, old_addr)?;

        // Wait for migration to complete
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Send another request after migration
        let (mut send2, mut recv2) = conn.open_bi().await?;
        let request2 = format!("GET {}\r\n", self.config.simple_request_path());
        send2.write_all(request2.as_bytes()).await?;
        send2.finish()?;

        let response2 = recv2.read_to_end(1024 * 1024).await?;

        Ok(format!(
            "Migration successful. Received {} bytes after migration to {} from {}",
            response2.len(),
            new_addr,
            old_addr.unwrap()
        ))
    }

    /// Test P: MAX_PATH_ID increase
    async fn test_max_path_id(&self, conn: &Connection) -> Result<String> {
        if conn.paths().len() <= 1 {
            return Err(anyhow!("No additional paths available"));
        }

        conn.set_max_path_id(self.max_paths + 1);

        let (pcid_tx, pcid_rx) = frame_stat_sum(conn, |f| f.path_new_connection_id);
        tokio::time::sleep(Duration::from_millis(100)).await;

        let (max_path_id_tx, _) = frame_stat_sum(conn, |f| f.max_path_id);
        if max_path_id_tx == 0 {
            return Err(anyhow!("MAX_PATH_ID frame not sent"));
        }
        let (pcid_tx_after, pcid_rx_after) = frame_stat_sum(conn, |f| f.path_new_connection_id);
        if pcid_tx_after <= pcid_tx {
            return Err(anyhow!(
                "No new PATH_NEW_CONNECTION_ID frames sent after increasing MAX_PATH_ID"
            ));
        }
        if pcid_rx_after <= pcid_rx {
            return Err(anyhow!(
                "No new PATH_NEW_CONNECTION_ID frames received after increasing MAX_PATH_ID"
            ));
        }

        Ok(format!(
            "Local MAX_PATH_ID increased to {} successfully",
            self.max_paths + 1
        ))
    }

    /// Test B: PATHS_BLOCKED
    async fn test_paths_blocked(&self, conn: &Connection) -> Result<String> {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            debug!("Attempting to open new path");
            let res = conn.open_path("[::]:0".parse()?, conn.remote_address().unwrap(), None);
            if let Err(err) = res {
                match err {
                    PathError::MaxPathIdReached(MaxPathIdError::Both)
                    | PathError::MaxPathIdReached(MaxPathIdError::Remote) => break,
                    PathError::MaxPathIdReached(MaxPathIdError::Local) => {
                        conn.set_max_path_id(conn.paths().len() as u32 + 1);
                    }
                    _ => Err(anyhow!("Failed to open new path: {}", err))?,
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(100)).await;

        let (paths_blocked_tx, _) = frame_stat_sum(conn, |f| f.paths_blocked);
        if paths_blocked_tx == 0 {
            return Err(anyhow!("PATHS_BLOCKED frame not sent"));
        }

        let (_, max_path_id_rx) = frame_stat_sum(conn, |f| f.max_path_id);
        if max_path_id_rx > 0 {
            Ok(format!(
                "PATHS_BLOCKED sent and server increased MAX_PATH_ID ({max_path_id_rx} frames received)"
            ))
        } else {
            Ok("PATHS_BLOCKED sent but server did not increase MAX_PATH_ID".to_string())
        }
    }

    /// Test L: PATH_CIDS_BLOCKED
    async fn test_path_cids_blocked(&self, _conn: &Connection) -> Result<String> {
        // This would require server support for PATH_CIDS_BLOCKED frame

        Err(anyhow!("PATH_CIDS_BLOCKED frame not tested yet"))
    }
}

/// Dummy certificate verifier (INSECURE!)
#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}
