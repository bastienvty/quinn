use std::{
    any::Any,
    collections::VecDeque,
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker, ready},
};

use bytes::Bytes;
use pin_project_lite::pin_project;
use rustc_hash::{FxHashMap, FxHashSet};
use thiserror::Error;
use tokio::sync::{Notify, futures::Notified, mpsc, oneshot};
use tracing::{Instrument, Span, debug, debug_span, trace, warn};

use crate::{
    ConnectionEvent, Duration, Instant, SocketEvent, VarInt,
    endpoint::SocketWrapper,
    mutex::Mutex,
    path::{Path, PendingPath},
    recv_stream::RecvStream,
    runtime::{AsyncTimer, Runtime, UdpPoller},
    send_stream::SendStream,
    udp_transmit,
};
use proto::{
    ClosePathError, ConnectionError, ConnectionHandle, ConnectionStats, Dir, EndpointEvent,
    GroupError, GroupEvent, GroupId, IntoPathId, MaybeFrame, PathError, PathEvent, PathId,
    PathStats, Side, StreamEvent, StreamId, TransportErrorCode, congestion::Controller,
};

/// In-progress connection attempt future
#[derive(Debug)]
pub struct Connecting {
    conn: Option<ConnectionRef>,
    connected: oneshot::Receiver<bool>,
    handshake_data_ready: Option<oneshot::Receiver<()>>,
}

impl Connecting {
    pub(crate) fn new(
        handle: ConnectionHandle,
        conn: proto::Connection,
        endpoint_events: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
        socket_events: mpsc::UnboundedSender<SocketEvent>,
        conn_events: mpsc::UnboundedReceiver<ConnectionEvent>,
        initial_socket: SocketWrapper,
        sockets: FxHashSet<SocketWrapper>,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let (on_handshake_data_send, on_handshake_data_recv) = oneshot::channel();
        let (on_connected_send, on_connected_recv) = oneshot::channel();
        let conn = ConnectionRef::new(
            handle,
            conn,
            endpoint_events,
            socket_events,
            conn_events,
            on_handshake_data_send,
            on_connected_send,
            initial_socket,
            sockets,
            runtime.clone(),
        );

        let driver = ConnectionDriver(conn.clone());
        runtime.spawn(Box::pin(
            async {
                if let Err(e) = driver.await {
                    tracing::error!("I/O error: {e}");
                }
            }
            .instrument(Span::current()),
        ));

        Self {
            conn: Some(conn),
            connected: on_connected_recv,
            handshake_data_ready: Some(on_handshake_data_recv),
        }
    }

    /// Convert into a 0-RTT or 0.5-RTT connection at the cost of weakened security
    ///
    /// Returns `Ok` immediately if the local endpoint is able to attempt sending 0/0.5-RTT data.
    /// If so, the returned [`Connection`] can be used to send application data without waiting for
    /// the rest of the handshake to complete, at the cost of weakened cryptographic security
    /// guarantees. The returned [`ZeroRttAccepted`] future resolves when the handshake does
    /// complete, at which point subsequently opened streams and written data will have full
    /// cryptographic protection.
    ///
    /// ## Outgoing
    ///
    /// For outgoing connections, the initial attempt to convert to a [`Connection`] which sends
    /// 0-RTT data will proceed if the [`crypto::ClientConfig`][crate::crypto::ClientConfig]
    /// attempts to resume a previous TLS session. However, **the remote endpoint may not actually
    /// _accept_ the 0-RTT data**--yet still accept the connection attempt in general. This
    /// possibility is conveyed through the [`ZeroRttAccepted`] future--when the handshake
    /// completes, it resolves to true if the 0-RTT data was accepted and false if it was rejected.
    /// If it was rejected, the existence of streams opened and other application data sent prior
    /// to the handshake completing will not be conveyed to the remote application, and local
    /// operations on them will return `ZeroRttRejected` errors.
    ///
    /// A server may reject 0-RTT data at its discretion, but accepting 0-RTT data requires the
    /// relevant resumption state to be stored in the server, which servers may limit or lose for
    /// various reasons including not persisting resumption state across server restarts.
    ///
    /// If manually providing a [`crypto::ClientConfig`][crate::crypto::ClientConfig], check your
    /// implementation's docs for 0-RTT pitfalls.
    ///
    /// ## Incoming
    ///
    /// For incoming connections, conversion to 0.5-RTT will always fully succeed. `into_0rtt` will
    /// always return `Ok` and the [`ZeroRttAccepted`] will always resolve to true.
    ///
    /// If manually providing a [`crypto::ServerConfig`][crate::crypto::ServerConfig], check your
    /// implementation's docs for 0-RTT pitfalls.
    ///
    /// ## Security
    ///
    /// On outgoing connections, this enables transmission of 0-RTT data, which is vulnerable to
    /// replay attacks, and should therefore never invoke non-idempotent operations.
    ///
    /// On incoming connections, this enables transmission of 0.5-RTT data, which may be sent
    /// before TLS client authentication has occurred, and should therefore not be used to send
    /// data for which client authentication is being used.
    pub fn into_0rtt(mut self) -> Result<(Connection, ZeroRttAccepted), Self> {
        // This lock borrows `self` and would normally be dropped at the end of this scope, so we'll
        // have to release it explicitly before returning `self` by value.
        let conn = (self.conn.as_mut().unwrap()).state.lock("into_0rtt");

        let is_ok = conn.inner.has_0rtt() || conn.inner.side().is_server();
        drop(conn);

        if is_ok {
            let conn = self.conn.take().unwrap();
            Ok((Connection(conn), ZeroRttAccepted(self.connected)))
        } else {
            Err(self)
        }
    }

    /// Parameters negotiated during the handshake
    ///
    /// The dynamic type returned is determined by the configured
    /// [`Session`](proto::crypto::Session). For the default `rustls` session, the return value can
    /// be [`downcast`](Box::downcast) to a
    /// [`crypto::rustls::HandshakeData`](crate::crypto::rustls::HandshakeData).
    pub async fn handshake_data(&mut self) -> Result<Box<dyn Any>, ConnectionError> {
        // Taking &mut self allows us to use a single oneshot channel rather than dealing with
        // potentially many tasks waiting on the same event. It's a bit of a hack, but keeps things
        // simple.
        if let Some(x) = self.handshake_data_ready.take() {
            let _ = x.await;
        }
        let conn = self.conn.as_ref().unwrap();
        let inner = conn.state.lock("handshake");
        inner
            .inner
            .crypto_session()
            .handshake_data()
            .ok_or_else(|| {
                inner
                    .error
                    .clone()
                    .expect("spurious handshake data ready notification")
            })
    }

    /// The local IP address which was used when the peer established
    /// the connection
    ///
    /// This will be the same as the address the endpoint is bound to, even if
    /// the endpoint is bound to a wildcard address like `0.0.0.0` or `::`.
    ///
    /// This will return `None` if the initial path has been closed.
    ///
    /// Will panic if called after `poll` has returned `Ready`.
    pub fn local_ip(&self) -> Option<IpAddr> {
        let conn = self.conn.as_ref().unwrap();
        let inner = conn.state.lock("local_ip");

        inner
            .inner
            .local_address(PathId::INITIAL)
            .ok()
            .map(|addr| addr.ip())
    }

    /// The peer's initial UDP address
    ///
    /// Will panic if called after `poll` has returned `Ready`.
    pub fn remote_address(&self) -> SocketAddr {
        let conn_ref: &ConnectionRef = self.conn.as_ref().expect("used after yielding Ready");
        conn_ref
            .state
            .lock("remote_address")
            .inner
            .remote_address(PathId::INITIAL)
            .unwrap() // safe to unwrap because initial path cannot be closed during connection establishment
    }
}

impl Future for Connecting {
    type Output = Result<Connection, ConnectionError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        Pin::new(&mut self.connected).poll(cx).map(|_| {
            let conn = self.conn.take().unwrap();
            let inner = conn.state.lock("connecting");
            if inner.connected {
                drop(inner);
                Ok(Connection(conn))
            } else {
                Err(inner
                    .error
                    .clone()
                    .expect("connected signaled without connection success or error"))
            }
        })
    }
}

/// Future that completes when a connection is fully established
///
/// For clients, the resulting value indicates if 0-RTT was accepted. For servers, the resulting
/// value is meaningless.
pub struct ZeroRttAccepted(oneshot::Receiver<bool>);

impl Future for ZeroRttAccepted {
    type Output = bool;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx).map(|x| x.unwrap_or(false))
    }
}

/// A future that drives protocol logic for a connection
///
/// This future handles the protocol logic for a single connection, routing events from the
/// `Connection` API object to the `Endpoint` task and the related stream-related interfaces.
/// It also keeps track of outstanding timeouts for the `Connection`.
///
/// If the connection encounters an error condition, this future will yield an error. It will
/// terminate (yielding `Ok(())`) if the connection was closed without error. Unlike other
/// connection-related futures, this waits for the draining period to complete to ensure that
/// packets still in flight from the peer are handled gracefully.
#[must_use = "connection drivers must be spawned for their connections to function"]
#[derive(Debug)]
struct ConnectionDriver(ConnectionRef);

impl Future for ConnectionDriver {
    type Output = Result<(), io::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context) -> Poll<Self::Output> {
        let conn = &mut *self.0.state.lock("poll");

        let span = debug_span!("drive", id = conn.handle.0);
        let _guard = span.enter();

        if let Err(e) = conn.process_conn_events(&self.0.shared, cx) {
            conn.terminate(e, &self.0.shared);
            return Poll::Ready(Ok(()));
        }
        let mut keep_going = conn.drive_transmit(cx)?;
        // If a timer expires, there might be more to transmit. When we transmit something, we
        // might need to reset a timer. Hence, we must loop until neither happens.
        keep_going |= conn.drive_timer(cx);
        conn.forward_endpoint_events();
        conn.forward_app_events(&self.0.shared);

        if !conn.inner.is_drained() {
            if keep_going {
                // If the connection hasn't processed all tasks, schedule it again
                cx.waker().wake_by_ref();
            } else {
                conn.driver = Some(cx.waker().clone());
            }
            return Poll::Pending;
        }
        if conn.error.is_none() {
            unreachable!("drained connections always have an error");
        }
        Poll::Ready(Ok(()))
    }
}

/// A QUIC connection.
///
/// If all references to a connection (including every clone of the `Connection` handle, streams of
/// incoming streams, and the various stream types) have been dropped, then the connection will be
/// automatically closed with an `error_code` of 0 and an empty `reason`. You can also close the
/// connection explicitly by calling [`Connection::close()`].
///
/// Closing the connection immediately abandons efforts to deliver data to the peer.  Upon
/// receiving CONNECTION_CLOSE the peer *may* drop any stream data not yet delivered to the
/// application. [`Connection::close()`] describes in more detail how to gracefully close a
/// connection without losing application data.
///
/// May be cloned to obtain another handle to the same connection.
///
/// [`Connection::close()`]: Connection::close
#[derive(Debug, Clone)]
pub struct Connection(ConnectionRef);

impl Connection {
    /// Initiate a new outgoing unidirectional stream.
    ///
    /// Streams are cheap and instantaneous to open unless blocked by flow control. As a
    /// consequence, the peer won't be notified that a stream has been opened until the stream is
    /// actually used.
    ///
    /// When multipath is enabled, new streams start out in the default steering group: writes
    /// are scheduled across every available path. Call [`SendStream::set_group`] after opening
    /// to restrict the stream to a group's candidate paths (see [`Connection::create_group`]).
    ///
    /// [`SendStream::set_group`]: crate::SendStream::set_group
    /// [`Connection::create_group`]: Connection::create_group
    pub fn open_uni(&self) -> OpenUni<'_> {
        OpenUni {
            conn: &self.0,
            notify: self.0.shared.stream_budget_available[Dir::Uni as usize].notified(),
        }
    }

    /// Initiate a new outgoing bidirectional stream.
    ///
    /// Streams are cheap and instantaneous to open unless blocked by flow control. As a
    /// consequence, the peer won't be notified that a stream has been opened until the stream is
    /// actually used. Calling [`open_bi()`] then waiting on the [`RecvStream`] without writing
    /// anything to [`SendStream`] will never succeed.
    ///
    /// When multipath is enabled, new streams start out in the default steering group: writes
    /// are scheduled across every available path. Call [`SendStream::set_group`] after opening
    /// to restrict the stream to a group's candidate paths (see [`Connection::create_group`]).
    ///
    /// [`open_bi()`]: crate::Connection::open_bi
    /// [`SendStream`]: crate::SendStream
    /// [`RecvStream`]: crate::RecvStream
    /// [`SendStream::set_group`]: crate::SendStream::set_group
    /// [`Connection::create_group`]: Connection::create_group
    pub fn open_bi(&self) -> OpenBi<'_> {
        OpenBi {
            conn: &self.0,
            notify: self.0.shared.stream_budget_available[Dir::Bi as usize].notified(),
        }
    }

    /// Create a steering group pinned to the given candidate paths
    ///
    /// Each entry pairs a path with its priority within the group. Lower values are more
    /// preferred. Only the live candidates at the group's most preferred priority carry its
    /// data, the remaining entries are failover targets in priority order. A path may be
    /// named before it exists: that candidate starts out unusable and activates once the
    /// path is created and validated.
    ///
    /// Streams join the group with [`SendStream::set_group`]. The returned id stays valid
    /// for the lifetime of the connection. Passing no paths returns [`GroupId::DEFAULT`],
    /// whose candidate set is every path of the connection.
    ///
    /// [`SendStream::set_group`]: crate::SendStream::set_group
    pub fn create_group<P: IntoPathId>(&self, paths: &[(P, u8)]) -> GroupId {
        let mut state = self.0.state.lock("create_group");
        state.inner.streams().create_group(paths)
    }

    /// Change the priority of a candidate path within a steering group
    ///
    /// Lower values are more preferred. The group's carrying set is re-derived from the new
    /// ranking at the next transmission. Applies equally to [`GroupId::DEFAULT`], which
    /// re-ranks the connection's paths for streams in the default group.
    pub fn set_group_priority(
        &self,
        group: GroupId,
        path: impl IntoPathId,
        priority: u8,
    ) -> Result<(), GroupError> {
        let mut state = self.0.state.lock("set_group_priority");
        state
            .inner
            .streams()
            .set_group_priority(group, path, priority)?;
        // The new ranking may move queued data onto a path that was idle until now
        state.wake();
        Ok(())
    }

    /// Add a candidate path to a steering group
    ///
    /// The path joins the group's failover ranking at the given priority, lower values are
    /// more preferred. A path may be added before it exists: it starts out unusable and
    /// activates once the path is created and validated. The candidate set of
    /// [`GroupId::DEFAULT`] is every path of the connection and cannot be edited.
    pub fn add_group_path(
        &self,
        group: GroupId,
        path: impl IntoPathId,
        priority: u8,
    ) -> Result<(), GroupError> {
        let mut state = self.0.state.lock("add_group_path");
        state
            .inner
            .streams()
            .add_group_path(group, path, priority)?;
        // The new candidate may make queued data sendable on a path that was idle until now
        state.wake();
        Ok(())
    }

    /// Remove a candidate path from a steering group
    ///
    /// Member streams are unaffected and fail over to the group's remaining candidates.
    /// Removing the last candidate is rejected: a group can never be emptied by an edit.
    /// The candidate set of [`GroupId::DEFAULT`] is every path of the connection and
    /// cannot be edited.
    pub fn remove_group_path(
        &self,
        group: GroupId,
        path: impl IntoPathId,
    ) -> Result<(), GroupError> {
        let mut state = self.0.state.lock("remove_group_path");
        state.inner.streams().remove_group_path(group, path)?;
        // Removal can shift the carrying set onto paths that were idle until now
        state.wake();
        Ok(())
    }

    /// Accept the next incoming uni-directional stream
    pub fn accept_uni(&self) -> AcceptUni<'_> {
        AcceptUni {
            conn: &self.0,
            notify: self.0.shared.stream_incoming[Dir::Uni as usize].notified(),
        }
    }

    /// Accept the next incoming bidirectional stream
    ///
    /// **Important Note**: The `Connection` that calls [`open_bi()`] must write to its [`SendStream`]
    /// before the other `Connection` is able to `accept_bi()`. Calling [`open_bi()`] then
    /// waiting on the [`RecvStream`] without writing anything to [`SendStream`] will never succeed.
    ///
    /// [`accept_bi()`]: crate::Connection::accept_bi
    /// [`open_bi()`]: crate::Connection::open_bi
    /// [`SendStream`]: crate::SendStream
    /// [`RecvStream`]: crate::RecvStream
    pub fn accept_bi(&self) -> AcceptBi<'_> {
        AcceptBi {
            conn: &self.0,
            notify: self.0.shared.stream_incoming[Dir::Bi as usize].notified(),
        }
    }

    /// Receive an application datagram
    pub fn read_datagram(&self) -> ReadDatagram<'_> {
        ReadDatagram {
            conn: &self.0,
            notify: self.0.shared.datagram_received.notified(),
        }
    }

    /// Wait for the connection to be closed for any reason
    ///
    /// Despite the return type's name, closed connections are often not an error condition at the
    /// application layer. Cases that might be routine include [`ConnectionError::LocallyClosed`]
    /// and [`ConnectionError::ApplicationClosed`].
    pub async fn closed(&self) -> ConnectionError {
        {
            let conn = self.0.state.lock("closed");
            if let Some(error) = conn.error.as_ref() {
                return error.clone();
            }
            // Construct the future while the lock is held to ensure we can't miss a wakeup if
            // the `Notify` is signaled immediately after we release the lock. `await` it after
            // the lock guard is out of scope.
            self.0.shared.closed.notified()
        }
        .await;
        self.0
            .state
            .lock("closed")
            .error
            .as_ref()
            .expect("closed without an error")
            .clone()
    }

    /// If the connection is closed, the reason why.
    ///
    /// Returns `None` if the connection is still open.
    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.0.state.lock("close_reason").error.clone()
    }

    /// Close the connection immediately.
    ///
    /// Pending operations will fail immediately with [`ConnectionError::LocallyClosed`]. No
    /// more data is sent to the peer and the peer may drop buffered data upon receiving
    /// the CONNECTION_CLOSE frame.
    ///
    /// `error_code` and `reason` are not interpreted, and are provided directly to the peer.
    ///
    /// `reason` will be truncated to fit in a single packet with overhead; to improve odds that it
    /// is preserved in full, it should be kept under 1KiB.
    ///
    /// # Gracefully closing a connection
    ///
    /// Only the peer last receiving application data can be certain that all data is
    /// delivered. The only reliable action it can then take is to close the connection,
    /// potentially with a custom error code. The delivery of the final CONNECTION_CLOSE
    /// frame is very likely if both endpoints stay online long enough, and
    /// [`Endpoint::wait_idle()`] can be used to provide sufficient time. Otherwise, the
    /// remote peer will time out the connection, provided that the idle timeout is not
    /// disabled.
    ///
    /// The sending side can not guarantee all stream data is delivered to the remote
    /// application. It only knows the data is delivered to the QUIC stack of the remote
    /// endpoint. Once the local side sends a CONNECTION_CLOSE frame in response to calling
    /// [`close()`] the remote endpoint may drop any data it received but is as yet
    /// undelivered to the application, including data that was acknowledged as received to
    /// the local endpoint.
    ///
    /// [`ConnectionError::LocallyClosed`]: crate::ConnectionError::LocallyClosed
    /// [`Endpoint::wait_idle()`]: crate::Endpoint::wait_idle
    /// [`close()`]: Connection::close
    pub fn close(&self, error_code: VarInt, reason: &[u8]) {
        let conn = &mut *self.0.state.lock("close");
        conn.close(error_code, Bytes::copy_from_slice(reason), &self.0.shared);
    }

    /// Transmit `data` as an unreliable, unordered application datagram on the initial path
    ///
    /// Application datagrams are a low-level primitive. They may be lost or delivered out of order,
    /// and `data` must both fit inside a single QUIC packet and be smaller than the maximum
    /// dictated by the peer.
    ///
    /// Previously queued datagrams which are still unsent may be discarded to make space for this
    /// datagram, in order of oldest to newest.
    ///
    /// For multipath connections, use [`Path::send_datagram`](crate::Path::send_datagram) to
    /// target a specific path.
    pub fn send_datagram(&self, data: Bytes) -> Result<(), SendDatagramError> {
        let conn = &mut *self.0.state.lock("send_datagram");
        if let Some(ref x) = conn.error {
            return Err(SendDatagramError::ConnectionLost(x.clone()));
        }
        use proto::SendDatagramError::*;
        match conn.inner.datagrams().send(data, true) {
            Ok(()) => {
                conn.wake();
                Ok(())
            }
            Err(e) => Err(match e {
                Blocked(..) => unreachable!(),
                UnsupportedByPeer => SendDatagramError::UnsupportedByPeer,
                Disabled => SendDatagramError::Disabled,
                TooLarge => SendDatagramError::TooLarge,
                PathNotFound => SendDatagramError::PathNotFound,
            }),
        }
    }

    /// Transmit `data` as an unreliable, unordered application datagram on the initial path
    ///
    /// Unlike [`send_datagram()`], this method will wait for buffer space during congestion
    /// conditions, which effectively prioritizes old datagrams over new datagrams.
    ///
    /// See [`send_datagram()`] for details.
    ///
    /// For multipath connections, use [`Path::send_datagram_wait`](crate::Path::send_datagram_wait)
    /// to target a specific path.
    ///
    /// [`send_datagram()`]: Connection::send_datagram
    pub fn send_datagram_wait(&self, data: Bytes) -> SendDatagram<'_> {
        SendDatagram::new(&self.0, PathId::INITIAL, data)
    }

    /// Open a new network path to `remote` from `local`
    ///
    /// Establishes another concurrent path on a multipath QUIC connection. When `config` is
    /// provided it acts as a per-path override for this path only. Otherwise the path
    /// inherits the connection's default [`PathConfig`] from the [`TransportConfig`].
    ///
    /// The returned [`PendingPath`] resolves to a [`Path`] once `remote` completes address
    /// validation, or to a [`PathError`] if validation fails or the connection is lost.
    ///
    /// Requires the multipath extension to have been negotiated during the handshake and
    /// may only be called on the client side.
    ///
    /// [`PathConfig`]: proto::PathConfig
    /// [`TransportConfig`]: proto::TransportConfig
    pub fn open_path(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        config: Option<proto::PathConfig>,
    ) -> Result<PendingPath, PathError> {
        let mut state = self.0.state.lock("open_path");
        if let Some(ref e) = state.error {
            return Err(PathError::ConnectionLost(e.clone()));
        }
        if !state.inner.side().is_client() {
            return Err(PathError::ValidationFailed);
        }

        if local.is_ipv4() != remote.is_ipv4() {
            return Err(PathError::ValidationFailed);
        }

        let now = state.runtime.now();
        let runtime = state.runtime.clone();
        let path_id = state.inner.open_path(now, local, remote, config)?;

        // Try to get or create a socket for this path at the given address
        match state
            .sockets
            .get_or_create_for_path(runtime, path_id, local)
        {
            Ok(socket) => {
                // Update the actual local address used (in case of wildcard binding)
                let local_addr = socket.local_addr().map_err(|e| {
                    warn!(error = %e, "socket local_addr failed");
                    PathError::Io(e.kind())
                })?;
                state.inner.set_path_local_address(path_id, local_addr)?;
                state
                    .io_pollers
                    .insert(path_id, socket.0.clone().create_io_poller());

                state
                    .socket_events
                    .send(SocketEvent::Lease(socket))
                    .map_err(|_| PathError::ValidationFailed)?;
            }
            Err(e) => {
                warn!(error = %e, "socket creation failed");
                return Err(PathError::Io(e.kind()));
            }
        }

        // Create a oneshot channel for this specific path
        let (tx, rx) = oneshot::channel();
        state.pending_path_validations.insert(path_id, tx);

        state.wake();
        drop(state);

        Ok(PendingPath {
            path_id,
            conn: self.0.clone(),
            validation_rx: rx,
        })
    }

    /// Access an existing path by its [`PathId`] or raw `u32` identifier.
    ///
    /// Accepts anything that implements [`IntoPathId`], which is sealed to [`PathId`]
    /// and `u32`. A `u32` that does not correspond to an active path yields
    /// [`PathError::NotFound`].
    pub fn path(&self, path_id: impl IntoPathId) -> Result<Path, PathError> {
        let state = self.0.state.lock("path");
        if let Some(ref e) = state.error {
            return Err(PathError::ConnectionLost(e.clone()));
        }
        let path_id = state.inner.path_id(path_id).ok_or(PathError::NotFound)?;
        drop(state);
        Ok(Path {
            id: path_id,
            conn: self.0.clone(),
        })
    }

    /// List of currently active paths
    pub fn paths(&self) -> Vec<PathId> {
        self.0.state.lock("paths").inner.paths().collect()
    }

    /// Run `f` over the currently active paths without allocating
    ///
    /// The connection state mutex is held for the duration of `f`, so `f` should be
    /// short and must not call back into the connection.
    pub fn paths_with<R>(&self, f: impl FnOnce(&mut dyn Iterator<Item = PathId>) -> R) -> R {
        let state = self.0.state.lock("paths_with");
        let mut iter = state.inner.paths();
        f(&mut iter)
    }

    /// Request that a PING frame be sent to the peer
    pub fn ping(&self) {
        let mut state = self.0.state.lock("ping");
        if state.error.is_some() {
            return;
        }
        state.inner.ping();
        state.wake();
    }

    /// Compute the maximum size of datagrams that may be passed to [`send_datagram()`].
    ///
    /// Returns `None` if datagrams are unsupported by the peer or disabled locally.
    ///
    /// This may change over the lifetime of a connection according to variation in the path MTU
    /// estimate. The peer can also enforce an arbitrarily small fixed limit, but if the peer's
    /// limit is large this is guaranteed to be a little over a kilobyte at minimum.
    ///
    /// Not necessarily the maximum size of received datagrams.
    ///
    /// [`send_datagram()`]: Connection::send_datagram
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.0
            .state
            .lock("max_datagram_size")
            .inner
            .datagrams()
            .max_size(None)
    }

    /// Bytes available in the outgoing datagram buffer
    ///
    /// When greater than zero, calling [`send_datagram()`](Self::send_datagram) with a datagram of
    /// at most this size is guaranteed not to cause older datagrams to be dropped.
    pub fn datagram_send_buffer_space(&self) -> usize {
        self.0
            .state
            .lock("datagram_send_buffer_space")
            .inner
            .datagrams()
            .send_buffer_space()
    }

    /// The side of the connection (client or server)
    pub fn side(&self) -> Side {
        self.0.state.lock("side").inner.side()
    }

    /// The peer's UDP address on the initial path
    ///
    /// Returns `None` if the initial path has been closed. For multipath connections, use
    /// [`Path::remote_address`](crate::Path::remote_address) to query a specific path.
    pub fn remote_address(&self) -> Option<SocketAddr> {
        self.0
            .state
            .lock("remote_address")
            .inner
            .remote_address(PathId::INITIAL)
            .ok()
    }

    /// The local UDP address on the initial path
    ///
    /// Returns `None` if the initial path has been closed. For multipath connections, use
    /// [`Path::local_address`](crate::Path::local_address) to query a specific path.
    pub fn local_address(&self) -> Option<SocketAddr> {
        self.0
            .state
            .lock("local_ip")
            .inner
            .local_address(PathId::INITIAL)
            .ok()
    }

    /// Current best estimate of this connection's latency (round-trip-time)
    ///
    /// If multipath is enabled, this returns the minimum RTT among all paths.
    pub fn rtt(&self) -> Duration {
        self.0.state.lock("rtt").inner.rtt(None).unwrap_or_default()
    }

    /// Returns connection statistics
    pub fn stats(&self) -> ConnectionStats {
        self.0.state.lock("stats").inner.stats()
    }

    /// Statistics for the connection's initial path.
    pub fn path_stats(&self) -> PathStats {
        self.0
            .state
            .lock("path_stats")
            .inner
            .path_stats(PathId::INITIAL)
            .unwrap_or_default()
    }

    /// Statistics for every currently active path, paired with its [`PathId`].
    pub fn paths_stats(&self) -> Vec<(PathId, PathStats)> {
        self.0
            .state
            .lock("paths_stats")
            .inner
            .paths_stats()
            .collect()
    }

    /// Current state of the congestion control algorithm, for debugging purposes
    ///
    /// Returns the congestion state of the first available path in the connection.
    pub fn congestion_state(&self) -> Box<dyn Controller> {
        self.0
            .state
            .lock("congestion_state")
            .inner
            .congestion_state(None)
            .unwrap() // safe because congestion state is always available with `None`
            .clone_box()
    }

    /// Parameters negotiated during the handshake
    ///
    /// Guaranteed to return `Some` on fully established connections or after
    /// [`Connecting::handshake_data()`] succeeds. See that method's documentations for details on
    /// the returned value.
    ///
    /// [`Connection::handshake_data()`]: crate::Connecting::handshake_data
    pub fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.0
            .state
            .lock("handshake_data")
            .inner
            .crypto_session()
            .handshake_data()
    }

    /// Cryptographic identity of the peer
    ///
    /// The dynamic type returned is determined by the configured
    /// [`Session`](proto::crypto::Session). For the default `rustls` session, the return value can
    /// be [`downcast`](Box::downcast) to a <code>Vec<[rustls::pki_types::CertificateDer]></code>
    pub fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.0
            .state
            .lock("peer_identity")
            .inner
            .crypto_session()
            .peer_identity()
    }

    /// A stable identifier for this connection
    ///
    /// Peer addresses and connection IDs can change, but this value will remain
    /// fixed for the lifetime of the connection.
    pub fn stable_id(&self) -> usize {
        self.0.stable_id()
    }

    /// Update traffic keys spontaneously
    ///
    /// This primarily exists for testing purposes.
    pub fn force_key_update(&self) {
        self.0
            .state
            .lock("force_key_update")
            .inner
            .force_key_update()
    }

    /// Derive keying material from this connection's TLS session secrets.
    ///
    /// When both peers call this method with the same `label` and `context`
    /// arguments and `output` buffers of equal length, they will get the
    /// same sequence of bytes in `output`. These bytes are cryptographically
    /// strong and pseudorandom, and are suitable for use as keying material.
    ///
    /// See [RFC5705](https://tools.ietf.org/html/rfc5705) for more information.
    pub fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), proto::crypto::ExportKeyingMaterialError> {
        self.0
            .state
            .lock("export_keying_material")
            .inner
            .crypto_session()
            .export_keying_material(output, label, context)
    }

    /// Modify the number of remotely initiated unidirectional streams that may be concurrently open
    ///
    /// No streams may be opened by the peer unless fewer than `count` are already open. Large
    /// `count`s increase both minimum and worst-case memory consumption.
    pub fn set_max_concurrent_uni_streams(&self, count: VarInt) {
        let mut conn = self.0.state.lock("set_max_concurrent_uni_streams");
        conn.inner.set_max_concurrent_streams(Dir::Uni, count);
        // May need to send MAX_STREAMS to make progress
        conn.wake();
    }

    /// See [`proto::TransportConfig::send_window()`]
    pub fn set_send_window(&self, send_window: u64) {
        let mut conn = self.0.state.lock("set_send_window");
        conn.inner.set_send_window(send_window);
        conn.wake();
    }

    /// See [`proto::TransportConfig::receive_window()`]
    pub fn set_receive_window(&self, receive_window: VarInt) {
        let mut conn = self.0.state.lock("set_receive_window");
        conn.inner.set_receive_window(receive_window);
        conn.wake();
    }

    /// Modify the number of remotely initiated bidirectional streams that may be concurrently open
    ///
    /// No streams may be opened by the peer unless fewer than `count` are already open. Large
    /// `count`s increase both minimum and worst-case memory consumption.
    pub fn set_max_concurrent_bi_streams(&self, count: VarInt) {
        let mut conn = self.0.state.lock("set_max_concurrent_bi_streams");
        conn.inner.set_max_concurrent_streams(Dir::Bi, count);
        // May need to send MAX_STREAMS to make progress
        conn.wake();
    }

    /// Set the dscp field for outgoing packets from this connection
    pub fn set_dscp(&self, dscp: Option<u8>) {
        self.0.state.lock("set_dscp").inner.set_dscp(dscp);
    }

    /// Get the maximum path ID that can be used locally
    ///
    /// Returns `None` if multipath is not enabled
    pub fn local_max_path_id(&self) -> Option<PathId> {
        let conn = self.0.state.lock("local_max_path_id");
        self.is_multipath_enabled()
            .then(|| conn.inner.local_max_path_id())
    }

    /// Get the maximum path ID that the remote peer allows
    ///
    /// Returns `None` if multipath is not enabled
    pub fn remote_max_path_id(&self) -> Option<PathId> {
        let conn = self.0.state.lock("remote_max_path_id");
        self.is_multipath_enabled()
            .then(|| conn.inner.remote_max_path_id())
    }

    /// See [`TransportConfig::max_additional_paths()`]
    ///
    /// [`TransportConfig::max_additional_paths()`]: crate::TransportConfig::max_additional_paths
    pub fn set_max_path_id(&self, path_id: impl IntoPathId) {
        let mut conn = self.0.state.lock("set_max_path_id");
        let now = conn.runtime.now();
        conn.inner.set_max_path_id(now, path_id);
        // May need to send MAX_PATH_ID to make progress
        conn.wake();
    }

    /// Returns true if multipath is enabled for this connection
    pub fn is_multipath_enabled(&self) -> bool {
        let conn = self.0.state.lock("is_multipath_enabled");
        conn.inner.multipath_enabled()
    }

    /// Get a handle to the initial path
    ///
    /// Returns `Some(Path)` if multipath is enabled and the initial path is still active.
    /// Returns `None` if multipath is not enabled or if the initial path has been closed.
    ///
    /// The initial path is the path that was used to establish the connection. For multipath
    /// connections, you may want to manipulate this path (e.g., set it as backup, close it,
    /// or monitor its status).
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use quinn::{Endpoint, PathStatusType};
    /// # async fn example(endpoint: Endpoint) -> Result<(), Box<dyn std::error::Error>> {
    /// let conn = endpoint.connect(([127, 0, 0, 1], 4433).into(), "localhost")?.await?;
    ///
    /// // Get the initial path if multipath is enabled
    /// if let Some(initial_path) = conn.initial_path() {
    ///     // Set it as backup
    ///     initial_path.set_status(PathStatusType::Backup)?;
    ///
    ///     // Later, you might close it
    ///     initial_path.close().await?;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn initial_path(&self) -> Option<Path> {
        let state = self.0.state.lock("initial_path");

        // Only return path if multipath is enabled
        if !state.inner.multipath_enabled() {
            return None;
        }

        // Check if initial path still exists
        if state.inner.paths().any(|p| p == PathId::INITIAL) {
            drop(state);
            Some(Path {
                id: PathId::INITIAL,
                conn: self.0.clone(),
            })
        } else {
            None
        }
    }

    /// Receive the next path event
    ///
    /// Returns a future that resolves to the next path event that occurs on this connection.
    /// Path events notify the application about changes to multipath state, including:
    /// - Path validation completion
    /// - Remote path status changes (available/backup)
    /// - Path closure (locally or remotely initiated)
    /// - Path abandonment (all state cleaned up)
    /// - Path migration
    /// - Peer path ID limits reached
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use quinn::Endpoint;
    /// # async fn example(endpoint: Endpoint) -> Result<(), Box<dyn std::error::Error>> {
    /// let conn = endpoint.connect(([127, 0, 0, 1], 4433).into(), "localhost")?.await?;
    ///
    /// // Spawn a task to handle path events
    /// let conn_clone = conn.clone();
    /// tokio::spawn(async move {
    ///     loop {
    ///         match conn_clone.read_path_event().await {
    ///             Ok(event) => {
    ///                 println!("Path event: {:?}", event);
    ///                 // Handle the event...
    ///             }
    ///             Err(e) => {
    ///                 eprintln!("Connection closed: {}", e);
    ///                 break;
    ///             }
    ///         }
    ///     }
    /// });
    /// # Ok(())
    /// # }
    /// ```
    pub fn read_path_event(&self) -> ReadPathEvent<'_> {
        ReadPathEvent {
            conn: &self.0,
            notify: self.0.shared.path_event_received.notified(),
        }
    }

    /// Receive the next steering group event
    ///
    /// Returns a future that resolves to the next group event that occurs on this
    /// connection. A group event reports a steering group losing its last usable candidate
    /// path ([`GroupEvent::Suspended`]) or regaining one ([`GroupEvent::Resumed`]). A
    /// suspended group's streams stall silently until the group resumes, so an application
    /// pinning streams to groups should watch these events to react, for example by opening
    /// a replacement path and adding it with [`Connection::add_group_path`].
    ///
    /// [`Connection::add_group_path`]: Connection::add_group_path
    pub fn read_group_event(&self) -> ReadGroupEvent<'_> {
        ReadGroupEvent {
            conn: &self.0,
            notify: self.0.shared.group_event_received.notified(),
        }
    }
}

pin_project! {
    /// Future produced by [`Connection::open_uni`]
    pub struct OpenUni<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for OpenUni<'_> {
    type Output = Result<SendStream, ConnectionError>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let (conn, id, is_0rtt) = ready!(poll_open(ctx, this.conn, this.notify, Dir::Uni))?;
        Poll::Ready(Ok(SendStream::new(conn, id, is_0rtt)))
    }
}

pin_project! {
    /// Future produced by [`Connection::open_bi`]
    pub struct OpenBi<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for OpenBi<'_> {
    type Output = Result<(SendStream, RecvStream), ConnectionError>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let (conn, id, is_0rtt) = ready!(poll_open(ctx, this.conn, this.notify, Dir::Bi))?;

        Poll::Ready(Ok((
            SendStream::new(conn.clone(), id, is_0rtt),
            RecvStream::new(conn, id, is_0rtt),
        )))
    }
}

fn poll_open<'a>(
    ctx: &mut Context<'_>,
    conn: &'a ConnectionRef,
    mut notify: Pin<&mut Notified<'a>>,
    dir: Dir,
) -> Poll<Result<(ConnectionRef, StreamId, bool), ConnectionError>> {
    let mut state = conn.state.lock("poll_open");
    if let Some(ref e) = state.error {
        return Poll::Ready(Err(e.clone()));
    } else if let Some(id) = state.inner.streams().open(dir) {
        let is_0rtt = state.inner.side().is_client() && state.inner.is_handshaking();
        drop(state); // Release the lock so clone can take it
        return Poll::Ready(Ok((conn.clone(), id, is_0rtt)));
    }
    loop {
        match notify.as_mut().poll(ctx) {
            // `state` lock ensures we didn't race with readiness
            Poll::Pending => return Poll::Pending,
            // Spurious wakeup, get a new future
            Poll::Ready(()) => {
                notify.set(conn.shared.stream_budget_available[dir as usize].notified())
            }
        }
    }
}

pin_project! {
    /// Future produced by [`Connection::accept_uni`]
    pub struct AcceptUni<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for AcceptUni<'_> {
    type Output = Result<RecvStream, ConnectionError>;

    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let (conn, id, is_0rtt) = ready!(poll_accept(ctx, this.conn, this.notify, Dir::Uni))?;
        Poll::Ready(Ok(RecvStream::new(conn, id, is_0rtt)))
    }
}

pin_project! {
    /// Future produced by [`Connection::accept_bi`]
    pub struct AcceptBi<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for AcceptBi<'_> {
    type Output = Result<(SendStream, RecvStream), ConnectionError>;

    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let (conn, id, is_0rtt) = ready!(poll_accept(ctx, this.conn, this.notify, Dir::Bi))?;
        Poll::Ready(Ok((
            SendStream::new(conn.clone(), id, is_0rtt),
            RecvStream::new(conn, id, is_0rtt),
        )))
    }
}

fn poll_accept<'a>(
    ctx: &mut Context<'_>,
    conn: &'a ConnectionRef,
    mut notify: Pin<&mut Notified<'a>>,
    dir: Dir,
) -> Poll<Result<(ConnectionRef, StreamId, bool), ConnectionError>> {
    let mut state = conn.state.lock("poll_accept");
    // Check for incoming streams before checking `state.error` so that already-received streams,
    // which are necessarily finite, can be drained from a closed connection.
    if let Some(id) = state.inner.streams().accept(dir) {
        let is_0rtt = state.inner.is_handshaking();
        state.wake(); // To send additional stream ID credit
        drop(state); // Release the lock so clone can take it
        return Poll::Ready(Ok((conn.clone(), id, is_0rtt)));
    } else if let Some(ref e) = state.error {
        return Poll::Ready(Err(e.clone()));
    }
    loop {
        match notify.as_mut().poll(ctx) {
            // `state` lock ensures we didn't race with readiness
            Poll::Pending => return Poll::Pending,
            // Spurious wakeup, get a new future
            Poll::Ready(()) => notify.set(conn.shared.stream_incoming[dir as usize].notified()),
        }
    }
}

pin_project! {
    /// Future produced by [`Connection::read_datagram`]
    pub struct ReadDatagram<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for ReadDatagram<'_> {
    type Output = Result<Bytes, ConnectionError>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut state = this.conn.state.lock("ReadDatagram::poll");
        // Check for buffered datagrams before checking `state.error` so that already-received
        // datagrams, which are necessarily finite, can be drained from a closed connection.
        if let Some(x) = state.inner.datagrams().recv() {
            return Poll::Ready(Ok(x));
        } else if let Some(ref e) = state.error {
            return Poll::Ready(Err(e.clone()));
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                // `state` lock ensures we didn't race with readiness
                Poll::Pending => return Poll::Pending,
                // Spurious wakeup, get a new future
                Poll::Ready(()) => this
                    .notify
                    .set(this.conn.shared.datagram_received.notified()),
            }
        }
    }
}

pin_project! {
    /// Future produced by [`Connection::send_datagram_wait`] or [`Path::send_datagram_wait`](crate::Path::send_datagram_wait)
    pub struct SendDatagram<'a> {
        conn: &'a ConnectionRef,
        path_id: PathId,
        data: Option<Bytes>,
        #[pin]
        notify: Notified<'a>,
    }
}

impl<'a> SendDatagram<'a> {
    pub(crate) fn new(conn: &'a ConnectionRef, path_id: PathId, data: Bytes) -> Self {
        Self {
            conn,
            path_id,
            data: Some(data),
            notify: conn.shared.datagrams_unblocked.notified(),
        }
    }
}

impl Future for SendDatagram<'_> {
    type Output = Result<(), SendDatagramError>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut state = this.conn.state.lock("SendDatagram::poll");
        if let Some(ref e) = state.error {
            return Poll::Ready(Err(SendDatagramError::ConnectionLost(e.clone())));
        }
        use proto::SendDatagramError::*;
        match state
            .inner
            .datagrams()
            .send_on_path(*this.path_id, this.data.take().unwrap(), false)
        {
            Ok(()) => {
                state.wake();
                Poll::Ready(Ok(()))
            }
            Err(e) => Poll::Ready(Err(match e {
                Blocked(data) => {
                    this.data.replace(data);
                    loop {
                        match this.notify.as_mut().poll(ctx) {
                            Poll::Pending => return Poll::Pending,
                            // Spurious wakeup, get a new future
                            Poll::Ready(()) => this
                                .notify
                                .set(this.conn.shared.datagrams_unblocked.notified()),
                        }
                    }
                }
                UnsupportedByPeer => SendDatagramError::UnsupportedByPeer,
                Disabled => SendDatagramError::Disabled,
                TooLarge => SendDatagramError::TooLarge,
                PathNotFound => SendDatagramError::PathNotFound,
            })),
        }
    }
}

pin_project! {
    pub struct ReadPathEvent<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for ReadPathEvent<'_> {
    type Output = Result<PathEvent, ConnectionError>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut state = this.conn.state.lock("ReadPathEvent::poll");
        if let Some(event) = state.path_events.pop_front() {
            return Poll::Ready(Ok(event));
        } else if let Some(ref e) = state.error {
            return Poll::Ready(Err(e.clone()));
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                // `state` lock ensures
                Poll::Pending => return Poll::Pending,
                // Spurious wakeup, get a new future
                Poll::Ready(()) => this
                    .notify
                    .set(this.conn.shared.path_event_received.notified()),
            }
        }
    }
}

pin_project! {
    /// Future produced by [`Connection::read_group_event`]
    pub struct ReadGroupEvent<'a> {
        conn: &'a ConnectionRef,
        #[pin]
        notify: Notified<'a>,
    }
}

impl Future for ReadGroupEvent<'_> {
    type Output = Result<GroupEvent, ConnectionError>;
    fn poll(self: Pin<&mut Self>, ctx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut this = self.project();
        let mut state = this.conn.state.lock("ReadGroupEvent::poll");
        if let Some(event) = state.group_events.pop_front() {
            return Poll::Ready(Ok(event));
        } else if let Some(ref e) = state.error {
            return Poll::Ready(Err(e.clone()));
        }
        loop {
            match this.notify.as_mut().poll(ctx) {
                // `state` lock ensures
                Poll::Pending => return Poll::Pending,
                // Spurious wakeup, get a new future
                Poll::Ready(()) => this
                    .notify
                    .set(this.conn.shared.group_event_received.notified()),
            }
        }
    }
}

/// Per-connection pool of UDP sockets, keyed both by [`PathId`] and by local address.
///
/// A path that shares its local address with another path also shares the underlying
/// socket, so one bound UDP socket can serve multiple paths.
#[derive(Default, Debug)]
struct SocketRegistry {
    /// Sockets currently assigned to a path.
    active: FxHashMap<PathId, SocketWrapper>,
    /// Sockets not currently assigned to any path, kept for reuse and keyed by their
    /// local address.
    available: FxHashMap<SocketAddr, SocketWrapper>,
}

impl SocketRegistry {
    fn new() -> Self {
        Self {
            active: FxHashMap::default(),
            available: FxHashMap::default(),
        }
    }

    /// Register `socket` as the active socket for `path_id`.
    ///
    /// Returns the socket previously assigned to this path, if any, so the caller
    /// can decide whether to drop it or requeue it as available.
    fn assign(&mut self, path_id: PathId, socket: SocketWrapper) -> Option<SocketWrapper> {
        self.active.insert(path_id, socket)
    }

    /// Release the socket bound to `path_id` and mark it available for reuse if
    /// no other active path is using the same local address.
    ///
    /// Returns the released socket's local address, or `None` if `path_id` had no
    /// active socket or the local address could not be resolved.
    fn unassign(&mut self, path_id: PathId) -> Option<SocketAddr> {
        let socket = self.active.remove(&path_id)?;
        let addr = socket.local_addr().ok()?;
        // Only park the socket as available if no other active path still uses it.
        if !self.active.values().any(|s| s.same_address(addr)) {
            self.make_available(socket);
        }
        Some(addr)
    }

    /// Add `socket` to the pool of sockets reusable by future paths.
    ///
    /// Silently drops the socket if its local address cannot be resolved, since we
    /// have no key to index it under.
    fn make_available(&mut self, socket: SocketWrapper) {
        if let Ok(addr) = socket.local_addr() {
            self.available.insert(addr, socket);
        }
    }

    /// Return the active socket for `path_id`, if any.
    fn get(&self, path_id: PathId) -> Option<&SocketWrapper> {
        self.active.get(&path_id)
    }

    /// Assign a socket bound to `addr` to `path_id`, creating one only if no
    /// existing socket already serves that address.
    ///
    /// Reuses a socket from the available pool first, then any active socket
    /// another path is already using at `addr`. Falls back to a fresh `bind`
    /// when neither is present.
    ///
    /// IPv6 sockets are made dual-stack when the platform allows it.
    fn get_or_create_for_path(
        &mut self,
        runtime: Arc<dyn Runtime>,
        path_id: PathId,
        addr: SocketAddr,
    ) -> io::Result<SocketWrapper> {
        // Check if we have an available socket at this address
        if let Some(socket) = self.available.remove(&addr) {
            self.assign(path_id, socket.clone());
            return Ok(socket);
        }

        // Check if any active path uses this address (can reuse the socket)
        // Clone the socket outside the loop to avoid borrow checker issues
        let existing_socket = self
            .active
            .values()
            .find(|&socket| socket.same_address(addr))
            .cloned();

        if let Some(socket) = existing_socket {
            self.assign(path_id, socket.clone());
            return Ok(socket);
        }

        // Create a new socket
        use socket2::{Domain, Protocol, Socket, Type};
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6() {
            if let Err(e) = socket.set_only_v6(false) {
                trace!(%e, "unable to make socket dual-stack");
            }
        }
        socket.bind(&addr.into())?;
        let socket = SocketWrapper(runtime.wrap_udp_socket(socket.into())?);
        self.active.insert(path_id, socket.clone());
        Ok(socket)
    }

    /// Redirect every path currently using `prev_addr` to `new_socket`.
    ///
    /// Used on local address change (for example after a migration) so all paths
    /// that shared the old bind survive on the new one.
    ///
    /// Returns the list of paths that were moved. If no active path was using `prev_addr`,
    /// the available pool is updated instead so the replacement socket is still reachable
    /// for future paths, and an empty list is returned.
    fn rebind(&mut self, prev_addr: SocketAddr, new_socket: SocketWrapper) -> Vec<PathId> {
        let mut rebound_paths = Vec::new();

        // Find all paths using the old address
        for (&path_id, socket) in &mut self.active {
            if socket.same_address(prev_addr) {
                *socket = new_socket.clone();
                rebound_paths.push(path_id);
            }
        }

        if !rebound_paths.is_empty() {
            return rebound_paths;
        }

        // We did not find any active paths using the old address
        // Check if we have an available socket at this address
        // If so, replace it with the new socket
        if let Some(_) = self.available.remove(&prev_addr) {
            self.available.insert(
                new_socket
                    .local_addr()
                    .expect("Failed to get local addr during rebind"),
                new_socket,
            );
        }

        // Empty list
        rebound_paths
    }

    /// Iterate over every `(path_id, socket)` pair currently in the active set.
    ///
    /// Released sockets sitting in the available pool are not visited.
    fn iter(&self) -> impl Iterator<Item = (PathId, &SocketWrapper)> {
        self.active.iter().map(|(k, v)| (*k, v))
    }
}

#[derive(Debug)]
pub(crate) struct ConnectionRef(Arc<ConnectionInner>);

impl ConnectionRef {
    #[allow(clippy::too_many_arguments)]
    fn new(
        handle: ConnectionHandle,
        conn: proto::Connection,
        endpoint_events: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
        socket_events: mpsc::UnboundedSender<SocketEvent>,
        conn_events: mpsc::UnboundedReceiver<ConnectionEvent>,
        on_handshake_data: oneshot::Sender<()>,
        on_connected: oneshot::Sender<bool>,
        initial_socket: SocketWrapper,
        sockets: FxHashSet<SocketWrapper>,
        runtime: Arc<dyn Runtime>,
    ) -> Self {
        let mut socket_reg = SocketRegistry::new();
        let mut io_pollers = FxHashMap::default();

        // For initial sockets, we need to handle them specially:
        // The initial path (PathId::INITIAL) will use the first socket
        // Any additional sockets are made available for future paths
        io_pollers.insert(PathId::INITIAL, initial_socket.0.clone().create_io_poller());
        socket_reg.assign(PathId::INITIAL, initial_socket);

        // Make remaining sockets available for future paths
        for socket in sockets {
            socket_reg.make_available(socket);
        }

        Self(Arc::new(ConnectionInner {
            state: Mutex::new(State {
                inner: conn,
                driver: None,
                handle,
                on_handshake_data: Some(on_handshake_data),
                on_connected: Some(on_connected),
                connected: false,
                timer: None,
                timer_deadline: None,
                conn_events,
                endpoint_events,
                socket_events,
                blocked_writers: FxHashMap::default(),
                blocked_readers: FxHashMap::default(),
                stopped: FxHashMap::default(),
                pending_path_validations: FxHashMap::default(),
                pending_path_closes: FxHashMap::default(),
                error: None,
                ref_count: 0,
                io_pollers,
                sockets: socket_reg,
                runtime,
                send_buffer: Vec::new(),
                buffered_transmit: None,
                path_events: VecDeque::with_capacity(MAX_PATH_EVENTS),
                group_events: VecDeque::with_capacity(MAX_GROUP_EVENTS),
            }),
            shared: Shared::default(),
        }))
    }

    fn stable_id(&self) -> usize {
        &*self.0 as *const _ as usize
    }
}

impl Clone for ConnectionRef {
    fn clone(&self) -> Self {
        self.state.lock("clone").ref_count += 1;
        Self(self.0.clone())
    }
}

impl Drop for ConnectionRef {
    fn drop(&mut self) {
        let conn = &mut *self.state.lock("drop");
        if let Some(x) = conn.ref_count.checked_sub(1) {
            conn.ref_count = x;
            if x == 0 && !conn.inner.is_closed() {
                // If the driver is alive, it's just it and us, so we'd better shut it down. If it's
                // not, we can't do any harm. If there were any streams being opened, then either
                // the connection will be closed for an unrelated reason or a fresh reference will
                // be constructed for the newly opened stream.
                conn.implicit_close(&self.shared);
            }
        }
    }
}

impl std::ops::Deref for ConnectionRef {
    type Target = ConnectionInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Debug)]
pub(crate) struct ConnectionInner {
    pub(crate) state: Mutex<State>,
    pub(crate) shared: Shared,
}

// TODO(@bastienvty): how to handle per-path events and notifications? For now we just notify on the connection, but that may cause some spurious wakeups for applications using multiple paths. We could add per-path notifiers if needed, but that adds some complexity to the API and implementation.
#[derive(Debug, Default)]
pub(crate) struct Shared {
    /// Notified when new streams may be locally initiated due to an increase in stream ID flow
    /// control budget
    stream_budget_available: [Notify; 2],
    /// Notified when the peer has initiated a new stream
    stream_incoming: [Notify; 2],
    datagram_received: Notify,
    datagrams_unblocked: Notify,
    /// Notified on path events reception
    path_event_received: Notify,
    /// Notified on steering group events reception
    group_event_received: Notify,
    closed: Notify,
}

pub(crate) struct State {
    pub(crate) inner: proto::Connection,
    driver: Option<Waker>,
    handle: ConnectionHandle,
    on_handshake_data: Option<oneshot::Sender<()>>,
    on_connected: Option<oneshot::Sender<bool>>,
    connected: bool,
    timer: Option<Pin<Box<dyn AsyncTimer>>>,
    timer_deadline: Option<Instant>,
    conn_events: mpsc::UnboundedReceiver<ConnectionEvent>,
    endpoint_events: mpsc::UnboundedSender<(ConnectionHandle, EndpointEvent)>,
    socket_events: mpsc::UnboundedSender<SocketEvent>,
    pub(crate) blocked_writers: FxHashMap<StreamId, Waker>,
    pub(crate) blocked_readers: FxHashMap<StreamId, Waker>,
    pub(crate) stopped: FxHashMap<StreamId, Arc<Notify>>,
    pending_path_validations: FxHashMap<PathId, oneshot::Sender<Result<(), PathError>>>,
    pub(crate) pending_path_closes:
        FxHashMap<PathId, oneshot::Sender<Result<TransportErrorCode, ClosePathError>>>,
    /// Always set to Some before the connection becomes drained
    pub(crate) error: Option<ConnectionError>,
    /// Number of live handles that can be used to initiate or handle I/O; excludes the driver
    ref_count: usize,
    sockets: SocketRegistry,
    io_pollers: FxHashMap<PathId, Pin<Box<dyn UdpPoller>>>,
    pub(crate) runtime: Arc<dyn Runtime>,
    send_buffer: Vec<u8>,
    /// We buffer a transmit when the underlying I/O would block
    buffered_transmit: Option<proto::Transmit>,
    /// Buffered path events waiting to be delivered to the application
    path_events: VecDeque<PathEvent>,
    /// Buffered steering group events waiting to be delivered to the application
    group_events: VecDeque<GroupEvent>,
}

impl State {
    fn drive_transmit(&mut self, cx: &mut Context) -> io::Result<bool> {
        let now = self.runtime.now();
        let mut transmits = 0;

        // Get min max_transmit_segments from any available socket so that
        // each path has the capacity to send at most that many segments.
        // TODO(@bastienvty): How to handle when paths have different limits more efficiently?
        let max_datagrams = self
            .sockets
            .iter()
            .map(|(_, socket)| socket.max_transmit_segments())
            .min()
            .unwrap_or(NonZeroUsize::MIN)
            .min(MAX_TRANSMIT_SEGMENTS);

        let mut transmit_iter = self.inner.poll_transmit(now, max_datagrams);

        loop {
            let t = match self.buffered_transmit.take() {
                Some(t) => t,
                None => {
                    self.send_buffer.clear();
                    match transmit_iter.poll_transmit(&mut self.send_buffer) {
                        Some(t) => {
                            transmits += match t.segment_size {
                                None => 1,
                                Some(s) => t.size.div_ceil(s), // round up
                            };
                            t
                        }
                        None => break,
                    }
                }
            };

            let path_id = t.path_id;
            match self.io_pollers.get_mut(&path_id) {
                None => {
                    trace!("No IO poller for path ID {}", path_id);
                    self.buffered_transmit = Some(t);
                    return Ok(true);
                }
                Some(poller) => {
                    if poller.as_mut().poll_writable(cx)?.is_pending() {
                        // Retry after a future wakeup
                        self.buffered_transmit = Some(t);
                        return Ok(false);
                    }
                }
            };

            let len = t.size;
            let socket = match self.sockets.get(path_id) {
                Some(socket) => socket,
                None => {
                    debug!("No socket for path ID {}", path_id);
                    self.buffered_transmit = Some(t);
                    return Ok(true);
                }
            };
            let retry = match socket.try_send(&udp_transmit(&t, &self.send_buffer[..len])) {
                Ok(()) => false,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => true,
                Err(e) => return Err(e),
            };
            if retry {
                // We thought the socket was writable, but it wasn't. Retry so that either another
                // `poll_writable` call determines that the socket is indeed not writable and
                // registers us for a wakeup, or the send succeeds if this really was just a
                // transient failure.
                self.buffered_transmit = Some(t);
                continue;
            }

            if transmits >= MAX_TRANSMIT_DATAGRAMS {
                // TODO: What isn't ideal here yet is that if we don't poll all
                // datagrams that could be sent we don't go into the `app_limited`
                // state and CWND continues to grow until we get here the next time.
                // See https://github.com/quinn-rs/quinn/issues/1126
                return Ok(true);
            }
        }

        Ok(false)
    }

    fn forward_endpoint_events(&mut self) {
        while let Some(event) = self.inner.poll_endpoint_events() {
            // If the endpoint driver is gone, noop.
            let _ = self.endpoint_events.send((self.handle, event));
        }
    }

    /// If this returns `Err`, the endpoint is dead, so the driver should exit immediately.
    fn process_conn_events(
        &mut self,
        shared: &Shared,
        cx: &mut Context,
    ) -> Result<(), ConnectionError> {
        loop {
            match self.conn_events.poll_recv(cx) {
                Poll::Ready(Some(ConnectionEvent::Rebind { prev_addr, socket })) => {
                    let rebound_paths = self.sockets.rebind(prev_addr, socket.clone());
                    for path_id in rebound_paths {
                        self.io_pollers
                            .insert(path_id, socket.0.clone().create_io_poller());
                        self.inner.local_address_changed(path_id);
                    }
                }
                Poll::Ready(Some(ConnectionEvent::Bind(socket))) => {
                    self.sockets.make_available(socket);
                }
                Poll::Ready(Some(ConnectionEvent::Proto(event))) => {
                    self.inner.handle_event(event);
                }
                Poll::Ready(Some(ConnectionEvent::Close { reason, error_code })) => {
                    self.close(error_code, reason, shared);
                }
                Poll::Ready(None) => {
                    return Err(ConnectionError::TransportError(proto::TransportError {
                        code: proto::TransportErrorCode::INTERNAL_ERROR,
                        frame: MaybeFrame::None,
                        reason: "endpoint driver future was dropped".to_string(),
                    }));
                }
                Poll::Pending => {
                    return Ok(());
                }
            }
        }
    }

    fn forward_app_events(&mut self, shared: &Shared) {
        while let Some(event) = self.inner.poll() {
            use proto::Event::*;
            match event {
                HandshakeDataReady => {
                    if let Some(x) = self.on_handshake_data.take() {
                        let _ = x.send(());
                    }
                }
                Connected => {
                    self.connected = true;
                    if let Some(x) = self.on_connected.take() {
                        // We don't care if the on-connected future was dropped
                        let _ = x.send(self.inner.accepted_0rtt());
                    }
                    if self.inner.side().is_client() && !self.inner.accepted_0rtt() {
                        // Wake up rejected 0-RTT streams so they can fail immediately with
                        // `ZeroRttRejected` errors.
                        wake_all(&mut self.blocked_writers);
                        wake_all(&mut self.blocked_readers);
                        wake_all_notify(&mut self.stopped);
                    }
                }
                ConnectionLost { reason } => {
                    self.terminate(reason, shared);
                }
                Stream(StreamEvent::Writable { id }) => wake_stream(id, &mut self.blocked_writers),
                Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
                    shared.stream_incoming[Dir::Uni as usize].notify_waiters();
                }
                Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                    shared.stream_incoming[Dir::Bi as usize].notify_waiters();
                }
                DatagramReceived => {
                    shared.datagram_received.notify_waiters();
                }
                DatagramsUnblocked => {
                    shared.datagrams_unblocked.notify_waiters();
                }
                Stream(StreamEvent::Readable { id }) => wake_stream(id, &mut self.blocked_readers),
                Stream(StreamEvent::Available { dir }) => {
                    // Might mean any number of streams are ready, so we wake up everyone
                    shared.stream_budget_available[dir as usize].notify_waiters();
                }
                Stream(StreamEvent::Finished { id }) => wake_stream_notify(id, &mut self.stopped),
                Stream(StreamEvent::Stopped { id, .. }) => {
                    wake_stream_notify(id, &mut self.stopped);
                    wake_stream(id, &mut self.blocked_writers);
                }
                Path(path_event) => {
                    match &path_event {
                        PathEvent::Opened { id, addr } => {
                            if self.inner.side().is_server() {
                                // Check if this path already has a socket assigned
                                if self.sockets.get(*id).is_some() {
                                    debug!("Path ID {} already has a socket assigned", id);
                                } else {
                                    // Try to get or create a socket for this path
                                    let runtime = self.runtime.clone();
                                    match self.sockets.get_or_create_for_path(runtime, *id, *addr) {
                                        Ok(socket) => {
                                            self.io_pollers
                                                .insert(*id, socket.0.clone().create_io_poller());
                                        }
                                        Err(_) => {
                                            debug!(
                                                "Failed to create socket for path ID {} at address {:?}",
                                                id, addr
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        PathEvent::Validated { id } => {
                            if let Some(tx) = self.pending_path_validations.remove(id) {
                                let _ = tx.send(Ok(()));
                            }
                        }
                        PathEvent::LocallyClosed { id, error } => {
                            if let Some(tx) = self.pending_path_validations.remove(id) {
                                let _ = tx.send(Err(error.clone()));
                            }
                            if let Some(tx) = self.pending_path_closes.remove(id) {
                                let _ = tx.send(Err(ClosePathError::AlreadyClosed));
                            }
                        }
                        PathEvent::Closed { id, error_code } => {
                            if let Some(tx) = self.pending_path_validations.remove(id) {
                                let _ = tx.send(Err(PathError::ValidationFailed));
                            }
                            if let Some(tx) = self.pending_path_closes.remove(id) {
                                let _ = tx.send(Ok(*error_code));
                            }
                        }
                        PathEvent::Migrated { prev_addr, addr } => {
                            if self.inner.side().is_client() {
                                // Migration means the path is now using a different address
                                // We need to rebind the socket associated with the old address to the new one
                                let _ = self.socket_events.send(SocketEvent::Release(*prev_addr));
                                // Note: The socket manager already handles socket reuse,
                                // so paths will automatically use the right socket for the new address
                                debug!("Path migrated from {:?} to {:?}", prev_addr, addr);
                            }
                        }
                        PathEvent::Abandoned { id, path_stats: _ } => {
                            // The socket gets available for future paths
                            self.sockets.unassign(*id);
                            self.io_pollers.remove(id);
                        }
                        _ => {} // Other events do not require specific action
                    }
                    if self.path_events.len() >= MAX_PATH_EVENTS {
                        self.path_events.pop_front();
                    }
                    self.path_events.push_back(path_event);
                    shared.path_event_received.notify_waiters();
                }
                Group(group_event) => {
                    if self.group_events.len() >= MAX_GROUP_EVENTS {
                        self.group_events.pop_front();
                    }
                    self.group_events.push_back(group_event);
                    shared.group_event_received.notify_waiters();
                }
            }
        }
    }

    fn drive_timer(&mut self, cx: &mut Context) -> bool {
        // Check whether we need to (re)set the timer. If so, we must poll again to ensure the
        // timer is registered with the runtime (and check whether it's already
        // expired).
        match self.inner.poll_timeout() {
            Some(deadline) => {
                if let Some(delay) = &mut self.timer {
                    // There is no need to reset the tokio timer if the deadline
                    // did not change
                    if self
                        .timer_deadline
                        .map(|current_deadline| current_deadline != deadline)
                        .unwrap_or(true)
                    {
                        delay.as_mut().reset(deadline);
                    }
                } else {
                    self.timer = Some(self.runtime.new_timer(deadline));
                }
                // Store the actual expiration time of the timer
                self.timer_deadline = Some(deadline);
            }
            None => {
                self.timer_deadline = None;
                return false;
            }
        }

        if self.timer_deadline.is_none() {
            return false;
        }

        let delay = self
            .timer
            .as_mut()
            .expect("timer must exist in this state")
            .as_mut();
        if delay.poll(cx).is_pending() {
            // Since there wasn't a timeout event, there is nothing new
            // for the connection to do
            return false;
        }

        // A timer expired, so the caller needs to check for
        // new transmits, which might cause new timers to be set.
        self.inner.handle_timeout(self.runtime.now());
        self.timer_deadline = None;
        true
    }

    /// Wake up a blocked `Driver` task to process I/O
    pub(crate) fn wake(&mut self) {
        if let Some(x) = self.driver.take() {
            x.wake();
        }
    }

    /// Used to wake up all blocked futures when the connection becomes closed for any reason
    fn terminate(&mut self, reason: ConnectionError, shared: &Shared) {
        self.error = Some(reason.clone());
        if let Some(x) = self.on_handshake_data.take() {
            let _ = x.send(());
        }
        self.pending_path_validations.drain().for_each(|(_, x)| {
            let _ = x.send(Err(PathError::ValidationFailed));
        });
        self.pending_path_closes.drain().for_each(|(_, x)| {
            let _ = x.send(Err(ClosePathError::AlreadyClosed));
        });
        wake_all(&mut self.blocked_writers);
        wake_all(&mut self.blocked_readers);
        shared.stream_budget_available[Dir::Uni as usize].notify_waiters();
        shared.stream_budget_available[Dir::Bi as usize].notify_waiters();
        shared.stream_incoming[Dir::Uni as usize].notify_waiters();
        shared.stream_incoming[Dir::Bi as usize].notify_waiters();
        shared.datagram_received.notify_waiters();
        shared.datagrams_unblocked.notify_waiters();
        shared.path_event_received.notify_waiters();
        shared.group_event_received.notify_waiters();
        if let Some(x) = self.on_connected.take() {
            let _ = x.send(false);
        }
        wake_all_notify(&mut self.stopped);
        shared.closed.notify_waiters();
    }

    fn close(&mut self, error_code: VarInt, reason: Bytes, shared: &Shared) {
        self.inner.close(self.runtime.now(), error_code, reason);
        self.terminate(ConnectionError::LocallyClosed, shared);
        self.wake();
    }

    /// Close for a reason other than the application's explicit request
    pub(crate) fn implicit_close(&mut self, shared: &Shared) {
        self.close(0u32.into(), Bytes::new(), shared);
    }

    pub(crate) fn check_0rtt(&self) -> Result<(), ()> {
        if self.inner.is_handshaking()
            || self.inner.accepted_0rtt()
            || self.inner.side().is_server()
        {
            Ok(())
        } else {
            Err(())
        }
    }
}

impl Drop for State {
    fn drop(&mut self) {
        if !self.inner.is_drained() {
            // Ensure the endpoint can tidy up
            let _ = self
                .endpoint_events
                .send((self.handle, proto::EndpointEvent::drained()));
        }
    }
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("State").field("inner", &self.inner).finish()
    }
}

fn wake_stream(stream_id: StreamId, wakers: &mut FxHashMap<StreamId, Waker>) {
    if let Some(waker) = wakers.remove(&stream_id) {
        waker.wake();
    }
}

fn wake_all(wakers: &mut FxHashMap<StreamId, Waker>) {
    wakers.drain().for_each(|(_, waker)| waker.wake())
}

fn wake_stream_notify(stream_id: StreamId, wakers: &mut FxHashMap<StreamId, Arc<Notify>>) {
    if let Some(notify) = wakers.remove(&stream_id) {
        notify.notify_waiters()
    }
}

fn wake_all_notify(wakers: &mut FxHashMap<StreamId, Arc<Notify>>) {
    wakers
        .drain()
        .for_each(|(_, notify)| notify.notify_waiters())
}

/// Errors that can arise when sending a datagram
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum SendDatagramError {
    /// The peer does not support receiving datagram frames
    #[error("datagrams not supported by peer")]
    UnsupportedByPeer,
    /// Datagram support is disabled locally
    #[error("datagram support disabled")]
    Disabled,
    /// The datagram is larger than the connection can currently accommodate
    ///
    /// Indicates that the path MTU minus overhead or the limit advertised by the peer has been
    /// exceeded.
    #[error("datagram too large")]
    TooLarge,
    /// The connection was lost
    #[error("connection lost")]
    ConnectionLost(#[from] ConnectionError),
    /// The path specified does not exist or is not active yet
    #[error("path not found")]
    PathNotFound,
}

/// The maximum amount of datagrams which will be produced in a single `drive_transmit` call
///
/// This limits the amount of CPU resources consumed by datagram generation,
/// and allows other tasks (like receiving ACKs) to run in between.
// TODO(@bastienvty): Would need adaptation with MPQUIC I think
const MAX_TRANSMIT_DATAGRAMS: usize = 20;

/// The maximum amount of datagrams that are sent in a single transmit
///
/// This can be lower than the maximum platform capabilities, to avoid excessive
/// memory allocations when calling `poll_transmit()`. Benchmarks have shown
/// that numbers around 10 are a good compromise.
const MAX_TRANSMIT_SEGMENTS: NonZeroUsize = NonZeroUsize::new(10).expect("known");

/// Maximum number of path events that can be buffered
///
/// Path events are infrequent compared to datagrams or stream events.
/// This buffer size should be sufficient for normal operation while preventing
/// unbounded memory growth.
const MAX_PATH_EVENTS: usize = 32;

/// Steering group suspensions track path liveness, which makes them as infrequent as
/// path events. The buffer bounds memory if the application does not drain them.
const MAX_GROUP_EVENTS: usize = 32;
