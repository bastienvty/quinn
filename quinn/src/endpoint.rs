use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    hash::{Hash, Hasher},
    io::{self, IoSliceMut},
    net::{SocketAddr, SocketAddrV6, UdpSocket},
    pin::Pin,
    str,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

#[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))]
use crate::runtime::default_runtime;
use crate::{
    Instant, SocketEvent,
    runtime::{AsyncUdpSocket, Runtime},
    udp_transmit,
};
use bytes::{Bytes, BytesMut};
use pin_project_lite::pin_project;
use proto::{
    self as proto, ClientConfig, ConnectError, ConnectionHandle, DatagramEvent, EndpointEvent,
    ServerConfig,
};
use rustc_hash::{FxHashMap, FxHashSet};
#[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring"),))]
use socket2::{Domain, Protocol, Socket, Type};
use tokio::sync::{Notify, futures::Notified, mpsc};
use tracing::{Instrument, Span};
use udp::{BATCH_SIZE, RecvMeta};

use crate::{
    ConnectionEvent, EndpointConfig, IO_LOOP_BOUND, RECV_TIME_BOUND, VarInt,
    connection::Connecting,
    incoming::{AcceptError, Incoming},
    work_limiter::WorkLimiter,
};

/// Wrapper around `Arc<dyn AsyncUdpSocket>` that implements Hash and Eq based on pointer equality
#[derive(Debug, Clone)]
pub(crate) struct SocketWrapper(pub(crate) Arc<dyn AsyncUdpSocket>);

impl SocketWrapper {
    fn count(&self) -> usize {
        Arc::strong_count(&self.0)
    }

    pub(crate) fn same_address(&self, other_addr: SocketAddr) -> bool {
        match self.0.local_addr() {
            Ok(addr) => {
                if addr.ip().is_unspecified() || other_addr.ip().is_unspecified() {
                    addr.port() == other_addr.port()
                } else {
                    addr == other_addr
                }
            }
            _ => false,
        }
    }
}

impl Hash for SocketWrapper {
    fn hash<H: Hasher>(&self, state: &mut H) {
        Arc::as_ptr(&self.0).hash(state);
    }
}

impl PartialEq for SocketWrapper {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for SocketWrapper {}

impl std::ops::Deref for SocketWrapper {
    type Target = Arc<dyn AsyncUdpSocket>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// A QUIC endpoint.
///
/// An endpoint corresponds to a single UDP socket, may host many connections, and may act as both
/// client and server for different connections.
///
/// May be cloned to obtain another handle to the same endpoint.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub(crate) inner: EndpointRef,
    pub(crate) default_client_config: Option<ClientConfig>,
    runtime: Arc<dyn Runtime>,
}

impl Endpoint {
    /// Helper to construct an endpoint for use with outgoing connections only
    ///
    /// Note that `addr` is the *local* address to bind to, which should usually be a wildcard
    /// address like `0.0.0.0:0` or `[::]:0`, which allow communication with any reachable IPv4 or
    /// IPv6 address respectively from an OS-assigned port.
    ///
    /// If an IPv6 address is provided, attempts to make the socket dual-stack so as to allow
    /// communication with both IPv4 and IPv6 addresses. As such, calling `Endpoint::client` with
    /// the address `[::]:0` is a reasonable default to maximize the ability to connect to other
    /// address. For example:
    ///
    /// ```
    /// quinn::Endpoint::client((std::net::Ipv6Addr::UNSPECIFIED, 0).into());
    /// ```
    ///
    /// Some environments may not allow creation of dual-stack sockets, in which case an IPv6
    /// client will only be able to connect to IPv6 servers. An IPv4 client is never dual-stack.
    #[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))] // `EndpointConfig::default()` is only available with these
    pub fn client(addr: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            if let Err(e) = socket.set_only_v6(false) {
                tracing::debug!(%e, "unable to make socket dual-stack");
            }
        }
        socket.bind(&addr.into())?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;

        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            runtime.wrap_udp_socket(socket.into())?,
            runtime,
        )
    }

    /// Returns relevant stats from this Endpoint
    pub fn stats(&self) -> EndpointStats {
        self.inner.state.lock().unwrap().stats
    }

    /// Helper to construct an endpoint for use with both incoming and outgoing connections
    ///
    /// Platform defaults for dual-stack sockets vary. For example, any socket bound to a wildcard
    /// IPv6 address on Windows will not by default be able to communicate with IPv4
    /// addresses. Portable applications should bind an address that matches the family they wish to
    /// communicate within.
    #[cfg(all(not(wasm_browser), any(feature = "aws-lc-rs", feature = "ring")))] // `EndpointConfig::default()` is only available with these
    pub fn server(config: ServerConfig, addr: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        let runtime =
            default_runtime().ok_or_else(|| io::Error::other("no async runtime found"))?;
        Self::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(config),
            runtime.wrap_udp_socket(socket)?,
            runtime,
        )
    }

    /// Construct an endpoint with arbitrary configuration and socket
    #[cfg(not(wasm_browser))]
    pub fn new(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: UdpSocket,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let socket = runtime.wrap_udp_socket(socket)?;
        Self::new_with_abstract_socket(config, server_config, socket, runtime)
    }

    /// Construct an endpoint with arbitrary configuration and pre-constructed abstract socket
    ///
    /// Useful when `socket` has additional state (e.g. sidechannels) attached for which shared
    /// ownership is needed.
    pub fn new_with_abstract_socket(
        config: EndpointConfig,
        server_config: Option<ServerConfig>,
        socket: Arc<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
    ) -> io::Result<Self> {
        let addr = socket.local_addr()?;
        let allow_mtud = !socket.may_fragment();
        let rc = EndpointRef::new(
            SocketWrapper(socket),
            proto::Endpoint::new(
                Arc::new(config),
                server_config.map(Arc::new),
                allow_mtud,
                None,
            ),
            addr.is_ipv6(),
            runtime.clone(),
        );
        let driver = EndpointDriver(rc.clone());
        runtime.spawn(Box::pin(
            async {
                if let Err(e) = driver.await {
                    tracing::error!("I/O error: {}", e);
                }
            }
            .instrument(Span::current()),
        ));
        Ok(Self {
            inner: rc,
            default_client_config: None,
            runtime,
        })
    }

    /// Get the next incoming connection attempt from a client
    ///
    /// Yields [`Incoming`]s, or `None` if the endpoint is [`close`](Self::close)d. [`Incoming`]
    /// can be `await`ed to obtain the final [`Connection`](crate::Connection), or used to e.g.
    /// filter connection attempts or force address validation, or converted into an intermediate
    /// `Connecting` future which can be used to e.g. send 0.5-RTT data.
    pub fn accept(&self) -> Accept<'_> {
        Accept {
            endpoint: self,
            notify: self.inner.shared.incoming.notified(),
        }
    }

    /// Set the client configuration used by `connect`
    pub fn set_default_client_config(&mut self, config: ClientConfig) {
        self.default_client_config = Some(config);
    }

    /// Connect to a remote endpoint
    ///
    /// `server_name` must be covered by the certificate presented by the server. This prevents a
    /// connection from being intercepted by an attacker with a valid certificate for some other
    /// server.
    ///
    /// May fail immediately due to configuration errors, or in the future if the connection could
    /// not be established.
    pub fn connect(&self, addr: SocketAddr, server_name: &str) -> Result<Connecting, ConnectError> {
        let config = match &self.default_client_config {
            Some(config) => config.clone(),
            None => return Err(ConnectError::NoDefaultClientConfig),
        };

        self.connect_with(config, addr, server_name)
    }

    /// Connect to a remote endpoint using a custom configuration.
    ///
    /// See [`connect()`] for details.
    ///
    /// [`connect()`]: Endpoint::connect
    pub fn connect_with(
        &self,
        config: ClientConfig,
        addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        self.initiate_connection(config, None, addr, server_name)
    }

    /// Connect to a remote endpoint from a specific local address
    ///
    /// This method allows you to specify which local socket address to use when the endpoint
    /// has multiple bound sockets. This is useful for multipath scenarios or when you need
    /// to control which network interface is used for the connection.
    ///
    /// **Important:** Before calling this function, you must first add the socket with the
    /// desired local address using [`listen()`] or [`listen_abstract()`] or use the socket
    /// specified at the endpoint creation. If the specified `local_addr` is not found among
    /// the endpoint's sockets, this function will return [`ConnectError::NoLocalSocket`].
    ///
    /// See [`connect()`] for details about the connection process.
    ///
    /// [`connect()`]: Endpoint::connect
    /// [`listen()`]: Endpoint::listen
    /// [`listen_abstract()`]: Endpoint::listen_abstract
    pub fn connect_from(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        let config = match &self.default_client_config {
            Some(config) => config.clone(),
            None => return Err(ConnectError::NoDefaultClientConfig),
        };

        self.connect_from_with(config, local_addr, server_addr, server_name)
    }

    /// Connect to a remote endpoint from a specific local address using a custom configuration
    ///
    /// Combines the functionality of [`connect_with()`] and [`connect_from()`].
    ///
    /// See [`connect_from()`] for details.
    ///
    /// [`connect_with()`]: Endpoint::connect_with
    /// [`connect_from()`]: Endpoint::connect_from
    pub fn connect_from_with(
        &self,
        config: ClientConfig,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        self.initiate_connection(config, Some(local_addr), server_addr, server_name)
    }

    /// Handle connection establishment for all variants
    ///
    /// This function is the core implementation behind [`connect()`], [`connect_with()`],
    /// [`connect_from()`], and [`connect_from_with()`]. It handles:
    /// - Socket selection based on the optional local address
    /// - Endpoint state validation (not stopped, valid IPv6 configuration)
    /// - Protocol-level connection initiation
    /// - Multipath socket distribution to the new connection
    ///
    /// [`connect()`]: Endpoint::connect
    /// [`connect_with()`]: Endpoint::connect_with
    /// [`connect_from()`]: Endpoint::connect_from
    /// [`connect_from_with()`]: Endpoint::connect_from_with
    fn initiate_connection(
        &self,
        config: ClientConfig,
        local_addr: Option<SocketAddr>,
        server_addr: SocketAddr,
        server_name: &str,
    ) -> Result<Connecting, ConnectError> {
        let mut endpoint = self.inner.state.lock().unwrap();
        if endpoint.driver_lost || endpoint.recv_state.connections.close.is_some() {
            return Err(ConnectError::EndpointStopping);
        }
        if server_addr.is_ipv6() && !endpoint.ipv6 {
            return Err(ConnectError::InvalidRemoteAddress(server_addr));
        }
        let server_addr = if endpoint.ipv6 {
            SocketAddr::V6(ensure_ipv6(server_addr))
        } else {
            server_addr
        };

        let (local_addr, initial_socket) = match local_addr {
            Some(addr) => {
                // Find socket with matching local address
                let socket = match endpoint
                    .sockets
                    .iter()
                    .find(|&s| s.same_address(addr))
                    .cloned()
                {
                    Some(s) => s,
                    None => return Err(ConnectError::NoLocalSocket(addr)),
                };
                (addr, socket)
            }
            None => {
                // Use the first socket in the set
                let socket = endpoint
                    .sockets
                    .iter()
                    .next()
                    .ok_or(ConnectError::NoSocketsAvailable)?
                    .clone();
                let local_addr = socket
                    .local_addr()
                    .map_err(|e| ConnectError::Io(e.kind()))?;
                (local_addr, socket)
            }
        };
        let (ch, conn) = endpoint.inner.connect(
            self.runtime.now(),
            config,
            local_addr,
            server_addr,
            server_name,
        )?;

        let sockets = endpoint
            .sockets
            .iter()
            .filter(|&s| s != &initial_socket)
            .cloned()
            .collect();
        endpoint.stats.outgoing_handshakes += 1;
        Ok(endpoint.recv_state.connections.insert(
            ch,
            conn,
            initial_socket,
            sockets,
            self.runtime.clone(),
        ))
    }

    /// Switch to a new UDP socket
    ///
    /// See [`Endpoint::rebind_abstract()`] for details.
    #[cfg(not(wasm_browser))]
    pub fn rebind(&self, socket: UdpSocket, old_addr: Option<SocketAddr>) -> io::Result<()> {
        self.rebind_abstract(self.runtime.wrap_udp_socket(socket)?, old_addr)
    }

    /// Switch to a new UDP socket
    ///
    /// Allows the endpoint's address to be updated live, affecting all active connections. Incoming
    /// connections and connections to servers unreachable from the new address will be lost.
    ///
    /// If `old_addr` is `Some(addr)`, the socket with that local address will be replaced. If
    /// `None`, the first socket in the set will be replaced.
    ///
    /// On error, the old UDP socket is retained.
    pub fn rebind_abstract(
        &self,
        socket: Arc<dyn AsyncUdpSocket>,
        old_addr: Option<SocketAddr>,
    ) -> io::Result<()> {
        let addr = socket.local_addr()?;
        let mut inner = self.inner.state.lock().unwrap();
        let new_socket = SocketWrapper(socket);

        let socket_to_replace = match old_addr {
            Some(old_addr) => {
                // Find socket with matching local address
                inner
                    .sockets
                    .iter()
                    .find(|s| s.same_address(old_addr))
                    .cloned()
            }
            None => {
                // Replace the first socket in the set
                inner.sockets.iter().nth(0).cloned()
            }
        };

        let prev_addr = if let Some(to_replace) = socket_to_replace {
            let prev_addr = to_replace.0.local_addr()?;
            if addr.is_ipv4() != prev_addr.is_ipv4() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "address family mismatch",
                ));
            } else {
                inner.sockets.insert(new_socket.clone());
                prev_addr
            }
        } else {
            return Err(io::Error::new(io::ErrorKind::Other, "No socket to replace"));
        };

        inner.ipv6 = addr.is_ipv6();

        // Update connection socket references
        for sender in inner.recv_state.connections.senders.values() {
            // Ignoring errors from dropped connections
            let _ = sender.send(ConnectionEvent::Rebind {
                prev_addr,
                socket: new_socket.clone(),
            });
        }
        if let Some(driver) = inner.driver.take() {
            // Ensure the driver can register for wake-ups from the new socket
            driver.wake();
        }

        Ok(())
    }

    /// Replace the server configuration, affecting new incoming connections only
    ///
    /// Useful for e.g. refreshing TLS certificates without disrupting existing connections.
    pub fn set_server_config(&self, server_config: Option<ServerConfig>) {
        self.inner
            .state
            .lock()
            .unwrap()
            .inner
            .set_server_config(server_config.map(Arc::new))
    }

    /// Add an additional UDP socket to the endpoint
    ///
    /// See [`listen_abstract()`] for details.
    ///
    /// [`listen_abstract()`]: Endpoint::listen_abstract
    pub fn listen(&self, socket: UdpSocket) -> io::Result<()> {
        self.listen_abstract(self.runtime.wrap_udp_socket(socket)?)
    }

    /// Add an additional abstract UDP socket to the endpoint
    ///
    /// Adds a new socket to the endpoint's set of sockets, allowing it to send and receive
    /// packets on multiple network interfaces or addresses. This is essential for:
    /// - **Multipath scenarios**: Using multiple network paths simultaneously
    /// - **Network interface control**: Selecting specific interfaces for connections
    /// - **Multi-homed setups**: Listening on multiple addresses
    ///
    /// The socket must be bound to a local address before being passed to this function.
    /// Once added, the socket can be used with [`connect_from()`] or [`connect_from_with()`]
    /// to initiate connections from its local address, and will automatically accept incoming
    /// connections.
    ///
    /// All existing connections will be notified of the new socket and can use it for
    /// additional paths in multipath scenarios.
    ///
    /// [`connect_from()`]: Endpoint::connect_from
    /// [`connect_from_with()`]: Endpoint::connect_from_with
    pub fn listen_abstract(&self, socket: Arc<dyn AsyncUdpSocket>) -> io::Result<()> {
        let mut inner = self.inner.state.lock().unwrap();
        let new_socket = SocketWrapper(socket);

        inner.sockets.insert(new_socket.clone());

        // Update connection socket references
        for sender in inner.recv_state.connections.senders.values() {
            // Ignoring errors from dropped connections
            let _ = sender.send(ConnectionEvent::Bind(new_socket.clone()));
        }
        if let Some(driver) = inner.driver.take() {
            // Ensure the driver can register for wake-ups from the new socket
            driver.wake();
        }

        Ok(())
    }

    /// Get one of the local `SocketAddr` the endpoint's socket is bound to.
    ///
    /// Deprecated in favour of [`Self::local_addrs`], which returns every address the
    /// endpoint is bound to. An endpoint can now own multiple sockets, therefore this method
    /// returns only one of them, chosen arbitrarily.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner
            .state
            .lock()
            .unwrap()
            .sockets
            .iter()
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no sockets bound"))?
            .local_addr()
    }

    /// Local addresses the endpoint is currently bound to.
    ///
    /// An endpoint may own multiple sockets (for example one per address family, or
    /// one per path on a multipath connection).
    ///
    /// Returns every address those sockets are bound to. The order is not guaranteed.
    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        self.inner
            .state
            .lock()
            .unwrap()
            .sockets
            .iter()
            .filter_map(|s| s.local_addr().ok())
            .collect()
    }

    /// Get the number of connections that are currently open
    pub fn open_connections(&self) -> usize {
        self.inner.state.lock().unwrap().inner.open_connections()
    }

    /// Close all of this endpoint's connections immediately and cease accepting new connections.
    ///
    /// See [`Connection::close()`] for details.
    ///
    /// [`Connection::close()`]: crate::Connection::close
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let reason = Bytes::copy_from_slice(reason);
        let mut endpoint = self.inner.state.lock().unwrap();
        endpoint.recv_state.connections.close = Some((error_code, reason.clone()));
        for sender in endpoint.recv_state.connections.senders.values() {
            // Ignoring errors from dropped connections
            let _ = sender.send(ConnectionEvent::Close {
                error_code,
                reason: reason.clone(),
            });
        }
        self.inner.shared.incoming.notify_waiters();
    }

    /// Wait for all connections on the endpoint to be cleanly shut down
    ///
    /// Waiting for this condition before exiting ensures that a good-faith effort is made to notify
    /// peers of recent connection closes, whereas exiting immediately could force them to wait out
    /// the idle timeout period.
    ///
    /// Does not proactively close existing connections or cause incoming connections to be
    /// rejected. Consider calling [`close()`] if that is desired.
    ///
    /// [`close()`]: Endpoint::close
    pub async fn wait_idle(&self) {
        loop {
            {
                let endpoint = &mut *self.inner.state.lock().unwrap();
                if endpoint.recv_state.connections.is_empty() {
                    break;
                }
                // Construct future while lock is held to avoid race
                self.inner.shared.idle.notified()
            }
            .await;
        }
    }

    /// Set the value of the dscp used for all new connection and packet that are not linked to a
    /// connection yet
    pub fn set_default_dscp(&self, dscp: Option<u8>) {
        self.inner
            .state
            .lock()
            .unwrap()
            .inner
            .set_default_dscp(dscp);
    }
}

/// Statistics on [Endpoint] activity
#[non_exhaustive]
#[derive(Debug, Default, Copy, Clone)]
pub struct EndpointStats {
    /// Cummulative number of Quic handshakes accepted by this [Endpoint]
    pub accepted_handshakes: u64,
    /// Cummulative number of Quic handshakes sent from this [Endpoint]
    pub outgoing_handshakes: u64,
    /// Cummulative number of Quic handshakes refused on this [Endpoint]
    pub refused_handshakes: u64,
    /// Cummulative number of Quic handshakes ignored on this [Endpoint]
    pub ignored_handshakes: u64,
}

/// A future that drives IO on an endpoint
///
/// This task functions as the switch point between the UDP socket object and the
/// `Endpoint` responsible for routing datagrams to their owning `Connection`.
/// In order to do so, it also facilitates the exchange of different types of events
/// flowing between the `Endpoint` and the tasks managing `Connection`s. As such,
/// running this task is necessary to keep the endpoint's connections running.
///
/// `EndpointDriver` futures terminate when all clones of the `Endpoint` have been dropped, or when
/// an I/O error occurs.
#[must_use = "endpoint drivers must be spawned for I/O to occur"]
#[derive(Debug)]
pub(crate) struct EndpointDriver(pub(crate) EndpointRef);

impl Future for EndpointDriver {
    type Output = Result<(), io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let mut endpoint = self.0.state.lock().unwrap();
        if endpoint.driver.is_none() {
            endpoint.driver = Some(cx.waker().clone());
        }

        let now = endpoint.runtime.now();
        let mut keep_going = false;
        endpoint.handle_socket_events(cx);
        keep_going |= endpoint.drive_recv(cx, now)?;
        keep_going |= endpoint.handle_events(cx, &self.0.shared);

        if !endpoint.recv_state.incoming.is_empty() {
            self.0.shared.incoming.notify_waiters();
        }

        if endpoint.ref_count == 0 && endpoint.recv_state.connections.is_empty() {
            Poll::Ready(Ok(()))
        } else {
            drop(endpoint);
            // If there is more work to do schedule the endpoint task again.
            // `wake_by_ref()` is called outside the lock to minimize
            // lock contention on a multithreaded runtime.
            if keep_going {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

impl Drop for EndpointDriver {
    fn drop(&mut self) {
        let mut endpoint = self.0.state.lock().unwrap();
        endpoint.driver_lost = true;
        self.0.shared.incoming.notify_waiters();
        // Drop all outgoing channels, signaling the termination of the endpoint to the associated
        // connections.
        endpoint.recv_state.connections.senders.clear();
    }
}

#[derive(Debug)]
pub(crate) struct EndpointInner {
    pub(crate) state: Mutex<State>,
    pub(crate) shared: Shared,
}

impl EndpointInner {
    pub(crate) fn accept(
        &self,
        incoming: proto::Incoming,
        server_config: Option<Arc<ServerConfig>>,
    ) -> Result<Connecting, AcceptError> {
        let mut state = self.state.lock().unwrap();
        let mut response_buffer = Vec::new();
        let initial_socket = state
            .sockets
            .iter()
            .find(|&s| s.same_address(incoming.local_address()))
            .ok_or_else(|| AcceptError::NoLocalSocket(incoming.local_address()))?
            .clone();
        let sockets = state
            .sockets
            .iter()
            .filter(|&s| s != &initial_socket)
            .cloned()
            .collect();
        let now = state.runtime.now();

        match state
            .inner
            .accept(incoming, now, &mut response_buffer, server_config)
        {
            Ok((handle, conn)) => {
                state.stats.accepted_handshakes += 1;
                let runtime = state.runtime.clone();
                Ok(state.recv_state.connections.insert(
                    handle,
                    conn,
                    initial_socket,
                    sockets,
                    runtime,
                ))
            }
            Err(error) => {
                if let Some(transmit) = error.response {
                    respond(transmit, &response_buffer, &**initial_socket);
                }
                Err(error.cause.into())
            }
        }
    }

    pub(crate) fn refuse(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock().unwrap();
        state.stats.refused_handshakes += 1;
        let local = incoming.local_address();
        let mut response_buffer = Vec::new();
        let transmit = state.inner.refuse(incoming, &mut response_buffer);
        match state.sockets.iter().find(|&s| s.same_address(local)) {
            Some(socket) => respond(transmit, &response_buffer, &***socket),
            None => {
                tracing::warn!(%local, "no socket bound to incoming's local address; dropping refuse response")
            }
        }
    }

    pub(crate) fn retry(&self, incoming: proto::Incoming) -> Result<(), proto::RetryError> {
        let mut state = self.state.lock().unwrap();
        let local = incoming.local_address();
        let mut response_buffer = Vec::new();
        let transmit = state.inner.retry(incoming, &mut response_buffer)?;
        match state.sockets.iter().find(|&s| s.same_address(local)) {
            Some(socket) => respond(transmit, &response_buffer, &***socket),
            None => {
                tracing::warn!(%local, "no socket bound to incoming's local address; dropping retry response")
            }
        }
        Ok(())
    }

    pub(crate) fn ignore(&self, incoming: proto::Incoming) {
        let mut state = self.state.lock().unwrap();
        state.stats.ignored_handshakes += 1;
        state.inner.ignore(incoming);
    }
}

#[derive(Debug)]
pub(crate) struct State {
    // TODO(@bastienvty): indexset for deterministic rotation order?
    // https://crates.io/crates/indexset
    sockets: FxHashSet<SocketWrapper>,
    inner: proto::Endpoint,
    recv_state: RecvState,
    driver: Option<Waker>,
    ipv6: bool, // TODO(@bastienvty): update with multiple sockets?
    events: mpsc::UnboundedReceiver<(ConnectionHandle, EndpointEvent)>,
    socket_events: mpsc::UnboundedReceiver<SocketEvent>,
    /// Number of live handles that can be used to initiate or handle I/O; excludes the driver
    ref_count: usize,
    driver_lost: bool,
    runtime: Arc<dyn Runtime>,
    stats: EndpointStats,
    socket_rotation_idx: usize,
}

#[derive(Debug)]
pub(crate) struct Shared {
    incoming: Notify,
    idle: Notify,
}

impl State {
    fn drive_recv(&mut self, cx: &mut Context, now: Instant) -> Result<bool, io::Error> {
        let get_time = || self.runtime.now();
        self.recv_state.recv_limiter.start_cycle(get_time);

        let mut keep_going = false;

        let start = self.socket_rotation_idx;
        for i in 0..self.sockets.len() {
            let idx = (start + i) % self.sockets.len();
            // safe: will always be Some as idx is in range
            let socket = self.sockets.iter().nth(idx).unwrap();
            let poll_res = self.recv_state.poll_socket(
                cx,
                &mut self.inner,
                &***socket,
                &*self.runtime,
                now,
            )?;
            keep_going |= poll_res;
            if poll_res {
                self.socket_rotation_idx = (idx + 1) % self.sockets.len();
                break;
            }
        }

        self.recv_state.recv_limiter.finish_cycle(get_time);

        Ok(keep_going)
    }

    fn handle_events(&mut self, cx: &mut Context, shared: &Shared) -> bool {
        for _ in 0..IO_LOOP_BOUND {
            let (ch, event) = match self.events.poll_recv(cx) {
                Poll::Ready(Some(x)) => x,
                Poll::Ready(None) => unreachable!("EndpointInner owns one sender"),
                Poll::Pending => {
                    return false;
                }
            };

            if event.is_drained() {
                self.recv_state.connections.senders.remove(&ch);
                if self.recv_state.connections.is_empty() {
                    shared.idle.notify_waiters();
                }
            }
            let Some(event) = self.inner.handle_event(ch, event) else {
                continue;
            };
            // Ignoring errors from dropped connections that haven't yet been cleaned up
            let _ = self
                .recv_state
                .connections
                .senders
                .get_mut(&ch)
                .unwrap()
                .send(ConnectionEvent::Proto(event));
        }

        true
    }

    fn handle_socket_events(&mut self, cx: &mut Context) {
        loop {
            let event = match self.socket_events.poll_recv(cx) {
                Poll::Ready(Some(x)) => x,
                Poll::Ready(None) => unreachable!("EndpointInner owns one sender"),
                Poll::Pending => {
                    break;
                }
            };

            match event {
                SocketEvent::Lease(socket) => {
                    self.sockets.insert(socket);
                }
                SocketEvent::Release(addr) => {
                    let socket = match self.sockets.iter().find(|&s| s.same_address(addr)) {
                        Some(s) => s.clone(),
                        None => {
                            tracing::debug!("Ignoring release of unknown socket {:?}", addr);
                            continue;
                        }
                    };
                    // Only remove if this is the last reference to the socket.
                    // We use a count of 2 because one reference is held
                    // in the sockets set, and one is held by the caller `socket`.
                    if socket.count() > 2 {
                        continue;
                    }
                    self.sockets.remove(&socket);
                }
            }
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        for incoming in self.recv_state.incoming.drain(..) {
            self.inner.ignore(incoming);
        }
    }
}

fn respond(transmit: proto::Transmit, response_buffer: &[u8], socket: &dyn AsyncUdpSocket) {
    // Send if there's kernel buffer space; otherwise, drop it
    //
    // As an endpoint-generated packet, we know this is an
    // immediate, stateless response to an unconnected peer,
    // one of:
    //
    // - A version negotiation response due to an unknown version
    // - A `CLOSE` due to a malformed or unwanted connection attempt
    // - A stateless reset due to an unrecognized connection
    // - A `Retry` packet due to a connection attempt when
    //   `use_retry` is set
    //
    // In each case, a well-behaved peer can be trusted to retry a
    // few times, which is guaranteed to produce the same response
    // from us. Repeated failures might at worst cause a peer's new
    // connection attempt to time out, which is acceptable if we're
    // under such heavy load that there's never room for this code
    // to transmit. This is morally equivalent to the packet getting
    // lost due to congestion further along the link, which
    // similarly relies on peer retries for recovery.
    _ = socket.try_send(&udp_transmit(&transmit, &response_buffer[..transmit.size]));
}

#[inline]
fn proto_ecn(ecn: udp::EcnCodepoint) -> proto::EcnCodepoint {
    match ecn {
        udp::EcnCodepoint::Ect0 => proto::EcnCodepoint::Ect0,
        udp::EcnCodepoint::Ect1 => proto::EcnCodepoint::Ect1,
        udp::EcnCodepoint::Ce => proto::EcnCodepoint::Ce,
    }
}

#[derive(Debug)]
struct ConnectionSet {
    /// Senders for communicating with the endpoint's connections
    senders: FxHashMap<ConnectionHandle, mpsc::UnboundedSender<ConnectionEvent>>,
    /// Stored to give out clones to new ConnectionInners
    sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
    /// Stored to give out clones to new ConnectionInners
    socket_sender: mpsc::UnboundedSender<SocketEvent>,
    /// Set if the endpoint has been manually closed
    close: Option<(VarInt, Bytes)>,
}

impl ConnectionSet {
    fn insert(
        &mut self,
        handle: ConnectionHandle,
        conn: proto::Connection,
        initial_socket: SocketWrapper,
        sockets: FxHashSet<SocketWrapper>,
        runtime: Arc<dyn Runtime>,
    ) -> Connecting {
        let (send, recv) = mpsc::unbounded_channel();
        if let Some((error_code, ref reason)) = self.close {
            send.send(ConnectionEvent::Close {
                error_code,
                reason: reason.clone(),
            })
            .unwrap();
        }
        self.senders.insert(handle, send);
        Connecting::new(
            handle,
            conn,
            self.sender.clone(),
            self.socket_sender.clone(),
            recv,
            initial_socket,
            sockets,
            runtime,
        )
    }

    fn is_empty(&self) -> bool {
        self.senders.is_empty()
    }
}

fn ensure_ipv6(x: SocketAddr) -> SocketAddrV6 {
    match x {
        SocketAddr::V6(x) => x,
        SocketAddr::V4(x) => SocketAddrV6::new(x.ip().to_ipv6_mapped(), x.port(), 0, 0),
    }
}

pin_project! {
    /// Future produced by [`Endpoint::accept`]
    pub struct Accept<'a> {
        endpoint: &'a Endpoint,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for Accept<'_> {
    type Output = Option<Incoming>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut endpoint = this.endpoint.inner.state.lock().unwrap();
        if endpoint.driver_lost {
            return Poll::Ready(None);
        }
        if let Some(incoming) = endpoint.recv_state.incoming.pop_front() {
            // Release the mutex lock on endpoint so cloning it doesn't deadlock
            drop(endpoint);
            let incoming = Incoming::new(incoming, this.endpoint.inner.clone());
            return Poll::Ready(Some(incoming));
        }
        if endpoint.recv_state.connections.close.is_some() {
            return Poll::Ready(None);
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                // `state` lock ensures we didn't race with readiness
                Poll::Pending => return Poll::Pending,
                // Spurious wakeup, get a new future
                Poll::Ready(()) => this
                    .notify
                    .set(this.endpoint.inner.shared.incoming.notified()),
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct EndpointRef(Arc<EndpointInner>);

impl EndpointRef {
    pub(crate) fn new(
        socket: SocketWrapper,
        inner: proto::Endpoint,
        ipv6: bool,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let (sender, events) = mpsc::unbounded_channel();
        let (socket_sender, socket_events) = mpsc::unbounded_channel();
        // TODO: Handle receive segments if paths have not same attributes
        let recv_state =
            RecvState::new(sender, socket_sender, socket.max_receive_segments(), &inner);
        Self(Arc::new(EndpointInner {
            shared: Shared {
                incoming: Notify::new(),
                idle: Notify::new(),
            },
            state: Mutex::new(State {
                sockets: FxHashSet::from_iter([socket]),
                inner,
                ipv6,
                events,
                socket_events,
                driver: None,
                ref_count: 0,
                driver_lost: false,
                recv_state,
                runtime,
                stats: EndpointStats::default(),
                socket_rotation_idx: 0,
            }),
        }))
    }
}

impl Clone for EndpointRef {
    fn clone(&self) -> Self {
        self.0.state.lock().unwrap().ref_count += 1;
        Self(self.0.clone())
    }
}

impl Drop for EndpointRef {
    fn drop(&mut self) {
        let endpoint = &mut *self.0.state.lock().unwrap();
        if let Some(x) = endpoint.ref_count.checked_sub(1) {
            endpoint.ref_count = x;
            if x == 0 {
                // If the driver is about to be on its own, ensure it can shut down if the last
                // connection is gone.
                if let Some(task) = endpoint.driver.take() {
                    task.wake();
                }
            }
        }
    }
}

impl std::ops::Deref for EndpointRef {
    type Target = EndpointInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// State directly involved in handling incoming packets
struct RecvState {
    incoming: VecDeque<proto::Incoming>,
    connections: ConnectionSet,
    recv_buf: Box<[u8]>,
    recv_limiter: WorkLimiter,
}

impl RecvState {
    fn new(
        sender: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
        socket_sender: mpsc::UnboundedSender<SocketEvent>,
        max_receive_segments: usize,
        endpoint: &proto::Endpoint,
    ) -> Self {
        let recv_buf = vec![
            0;
            endpoint.config().get_max_udp_payload_size().min(64 * 1024) as usize
                * max_receive_segments
                * BATCH_SIZE
        ];
        Self {
            connections: ConnectionSet {
                senders: FxHashMap::default(),
                sender,
                socket_sender,
                close: None,
            },
            incoming: VecDeque::new(),
            recv_buf: recv_buf.into(),
            recv_limiter: WorkLimiter::new(RECV_TIME_BOUND),
        }
    }

    fn poll_socket(
        &mut self,
        cx: &mut Context,
        endpoint: &mut proto::Endpoint,
        socket: &dyn AsyncUdpSocket,
        runtime: &dyn Runtime,
        now: Instant,
    ) -> Result<bool, io::Error> {
        let mut metas = [RecvMeta::default(); BATCH_SIZE];
        let mut iovs: [IoSliceMut; BATCH_SIZE] = {
            let mut bufs = self
                .recv_buf
                .chunks_mut(self.recv_buf.len() / BATCH_SIZE)
                .map(IoSliceMut::new);

            // expect() safe as self.recv_buf is chunked into BATCH_SIZE items
            // and iovs will be of size BATCH_SIZE, thus from_fn is called
            // exactly BATCH_SIZE times.
            std::array::from_fn(|_| bufs.next().expect("BATCH_SIZE elements"))
        };
        loop {
            match socket.poll_recv(cx, &mut iovs, &mut metas) {
                Poll::Ready(Ok(msgs)) => {
                    self.recv_limiter.record_work(msgs);
                    for (meta, buf) in metas.iter().zip(iovs.iter()).take(msgs) {
                        let mut data: BytesMut = buf[0..meta.len].into();
                        while !data.is_empty() {
                            let buf = data.split_to(meta.stride.min(data.len()));
                            let mut response_buffer = Vec::new();
                            let dst = match meta.dst {
                                Some(x) => x,
                                None => {
                                    tracing::warn!("Received packet without destination address");
                                    continue;
                                }
                            };
                            match endpoint.handle(
                                now,
                                meta.addr,
                                dst,
                                meta.ecn.map(proto_ecn),
                                buf,
                                &mut response_buffer,
                            ) {
                                Some(DatagramEvent::NewConnection(incoming)) => {
                                    if self.connections.close.is_none() {
                                        self.incoming.push_back(incoming);
                                    } else {
                                        let transmit =
                                            endpoint.refuse(incoming, &mut response_buffer);
                                        respond(transmit, &response_buffer, socket);
                                    }
                                }
                                Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                                    // Ignoring errors from dropped connections that haven't yet been cleaned up
                                    let _ = self
                                        .connections
                                        .senders
                                        .get_mut(&handle)
                                        .unwrap()
                                        .send(ConnectionEvent::Proto(event));
                                }
                                Some(DatagramEvent::Response(transmit)) => {
                                    respond(transmit, &response_buffer, socket);
                                }
                                None => {}
                            }
                        }
                    }
                }
                Poll::Pending => {
                    return Ok(false);
                }
                // Ignore ECONNRESET as it's undefined in QUIC and may be injected by an
                // attacker
                Poll::Ready(Err(ref e)) if e.kind() == io::ErrorKind::ConnectionReset => {
                    continue;
                }
                Poll::Ready(Err(e)) => {
                    return Err(e);
                }
            }
            if !self.recv_limiter.allow_work(|| runtime.now()) {
                return Ok(true);
            }
        }
    }
}

impl fmt::Debug for RecvState {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("RecvState")
            .field("incoming", &self.incoming)
            .field("connections", &self.connections)
            // recv_buf too large
            .field("recv_limiter", &self.recv_limiter)
            .finish_non_exhaustive()
    }
}
