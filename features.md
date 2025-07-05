# MPQUIC Features in Quinn

This document describes the Multipath QUIC (MPQUIC) implementation in Quinn, based on the
[IETF QUIC Multipath draft](https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath). The implementation enables
a single QUIC connection to utilize multiple network paths simultaneously for improved throughput, resilience, and
seamless network handoffs.

## Implemented Features

### Path Management

- **PathId system**: 32-bit identifiers with VarInt encoding for efficient network path identification.
- **Path lifecycle management**: Complete opening, validation, and closure with async Future-based coordination using
  oneshot channels.
- **Per-path state isolation**: Each path maintains independent congestion control, pacing, RTT estimation, and MTU
  discovery. This design choice treats each path as an independent connection, avoiding the complexity of coupled
  congestion control algorithms while providing better isolation and predictability.
- **Path validation**: Address validation with challenge-response mechanism (PATH_CHALLENGE/PATH_RESPONSE) and pending
  state tracking. Server-side paths require explicit validation to prevent amplification attacks; client-side paths are
  trusted by default.
- **Path closure**: Clean termination with proper resource cleanup and notification to waiting futures via PATH_ABANDON
  frames.
- **Path generation numbers**: Each path maintains a unique generation number (and monotonicity) for packet tracking,
  enabling correct handling of path migration and rebinding scenarios.
- **Path events**: Comprehensive event system for application monitoring (`Opened`, `Validated`, `Closed`,
  `LocallyClosed`, `Abandoned`, `RemoteStatus`, `Blocked`, `Migrated`).
- **N:N**: Dynamic multiple sockets per endpoint and connections with dynamic socket addition and rebinding.
- **Stateless reset tokens**: Only one CID active at the time for each path => one token per-path "supported". Previous
  active CID is retired and a new one is transmitted. The stateless token supported is replaced by the one of the newly
  active CID.
- **Path statistics**: Added byte transmission statistics (`total_sent`, `total_recvd`) to `PathData` for better
  monitoring.

### Frame Extensions

All MPQUIC frames use vendor-specific prefix `0x15228cXX`:

- **MAX_PATH_ID** (`0x15228c0c`): Flow control for path creation. If the maximum number of paths is reached, new paths
  cannot be created until existing paths are closed. The peer can send a MAX_PATH_ID frame to indicate that it has
  increased its local maximum path ID limit.
- **PATH_STATUS frame** (`0x15228c07/08`): Communicates path state changes between endpoints with status encoding
  (Backup/Available) and sequence numbering to handle out-of-order delivery. All the paths are considered `AVAILABLE`
  **locally** by default if not specified otherwise. To signal to its peer, the endpoint must send a PATH_STATUS frame.
- **Per-path acknowledgments**: PATH_ACK (`0x15228c00`) and PATH_ACK_ECN (`0x15228c01`) for path-specific ACK processing
  with separate packet number spaces per path. **Design decision**: ACKs are sent on the path they acknowledge to ensure
  accurate RTT measurements and similar network conditions.
- **Path abandonment**: Timeout-based abandonment with PATH_ABANDON frame (`0x15228c05`) support, removing all
  information state of a path at that point. PATH_ABANDON is ack-eliciting to ensure delivery. </br>**Design decision**:
  If corresponding PATH_ABANDON is never received to confirm the closure, the client will close the connection after a
  timeout to avoid an unknown state of a path.
- **Path responses**: Queued PATH_CHALLENGE/PATH_RESPONSE exchanges handled per-path.
- **PATH_NEW_CONNECTION_ID** (`0x15228c09`) / **PATH_RETIRE_CONNECTION_ID** (`0x15228c0a`): Per-path Connection ID
  management. At connection start, PATH_NEW_CONNECTION_ID frames populate CID pools for all paths. Initial CID for path
  0 is retired immediately for security by the server.
- **PATH_BLOCKED** (`0x15228c0d`): At the receiver's discretion, the frame is simply ignored for now. </br>**Future
  work**: Should implement application-level signaling when peer is blocked.
- **PATH_CIDS_BLOCKED** (`0x15228c0e`): Intelligent handling of CID exhaustion:
  - Never transmitted a CID and next_sequence is 0: Peer wants to open a path but cannot. Issue all first CIDs at once.
  - Already transmitted CIDs and peer retired some: Generate and transmit new CIDs to replenish pool.
  - Any other case is considered incoherent and ignored. If next_sequence is lower than current, frame is ignored (RFC
    doesn't specify behavior).

### Timeout & Recovery

- **Per-path PTO handling**: Probe timeouts calculated and managed independently per path using per-path RTT estimators.
- **Path-specific loss detection**: Congestion control and loss recovery isolated to individual paths, preventing
  congestion on one path from affecting others.
- **Packet tracking**: In-flight packet tracking with path generation numbers for correct removal on
  ACK/loss/abandonment.
- **Graceful degradation**: Connection continues operating on remaining paths when individual paths fail, only closing
  the connection when the last path is lost.

### Socket Management

- **N:N Dynamic Architecture**: Full support for multiple sockets per endpoint with dynamic socket management (feat:
  994ea571, ea657104).
- **Dynamic socket addition**: `listen()` API on `Endpoint` allows adding new sockets at runtime for accepting incoming
  connections on multiple interfaces.
- **Dynamic socket rebinding**: `rebind()` API on `Endpoint` replaces existing sockets by address, updating all paths
  using the old socket to use the new one.
- **Socket Registry**: Internal `SocketRegistry` system tracking active sockets per path and available sockets for
  future paths, enabling efficient socket reuse.
- **Socket reference management**: Removed `prev_sockets` tracking in favor of cleaner Release event system, simplifying
  socket lifecycle.
- **Socket Lease/Release Events**: Event-based system for dynamic socket lifecycle management between connections and
  endpoint. Sockets are leased when paths open and released when paths are abandoned.
- **Fair socket polling**: Round-robin rotation (`socket_rotation_idx`) ensures all sockets get fair polling time,
  preventing starvation when multiple sockets have pending data (feat: c50872f5).
- **WorkLimiter integration**: Single global WorkLimiter (50μs budget) manages CPU time across all sockets to prevent
  receive loop monopolization. See `WORKLIMITER_DOCUMENTATION.md` for complete details (feat: 7c04efbf, 23b66252).

### Client API

- **Connection opening**: `Endpoint::connect()` and `Endpoint::connect_with()` for establishing connections with
  optional multipath support.
- **Path opening**: `Connection::open_path(local, remote)` client-side API for opening additional paths with specified
  local and remote addresses. Returns `PendingPath` future that resolves when validation completes (feat: 128b5a67).
- **Path listing**: `Connection::paths()` returns list of currently active `PathId`s.
- **Per-path ping**: `Connection::ping_on_path(path_id)` sends PING frame on specific path for keep-alive or latency
  measurement (feat: 2e1c2149).
- **Path-specific queries**: APIs for querying per-path state:
  - `path_remote_address(path_id)`: Get remote address for specific path
  - `path_local_address(path_id)`: Get local address for specific path
  - `path_rtt(path_id)`: Get RTT estimate for specific path
  - `path_congestion_state(path_id)`: Get congestion control state for debugging
- **Multipath configuration**: APIs for configuring and querying multipath state:
  - `is_multipath_enabled()`: Check if multipath is enabled for connection
  - `local_max_path_id()`: Get maximum path ID supported locally
  - `remote_max_path_id()`: Get maximum path ID advertised by peer
  - `set_max_path_id(id)`: Update local maximum path ID limit
- **Multipath-aware connection establishment**: `Connecting` future resolves to `(Connection, Option<Path>)` where
  `Path` is returned for the initial path when multipath is enabled, providing immediate path handle.

### Configuration

- **Multipath enablement**: `TransportConfig::max_additional_paths(n)` enables multipath and sets maximum number of
  additional paths (beyond initial path). Setting to 0 enables extension but allows no additional paths (feat: 5b3ad69b,
  7c04efbf).
- **Default scheduler**: Automatically sets `MinRTTScheduler` as default when multipath is enabled, can be overridden.
- **Custom scheduler**: `TransportConfig::packet_scheduler(factory)` allows setting custom packet scheduler implementing
  `PacketSchedulerFactory` trait.
- **Scheduler availability**: Three built-in schedulers (MinRTT, RoundRobin, Random) exposed through `quinn::scheduler`
  module.

### Testing

- **Unit tests**: Frame encoding/decoding tests for all MPQUIC frames (PATH_ACK, PATH_ABANDON, PATH_STATUS, etc.).
- **Path lifecycle tests**: Opening, validation, and closure of paths with proper state transitions.
- **CID management tests**: CID rotation, retirement, and PATH_CIDS_BLOCKED handling (feat: c4c05de9, ec95b174,
  f98223e8).
- **Migration tests**: Path migration and rebinding scenarios with socket address changes (feat: c233770f).
- **Stateless reset tests**: Validation of stateless reset token behavior per path (feat: 181c6f8b).
- **PATH_ABANDON tests**: Ack-eliciting behavior and path abandonment confirmation (feat: 9695c3cd, 181c6f8b).
- **PATHS_BLOCKED handling**: Tests for MaxPathId errors with different scenarios (Local, Remote, Both) (feat:
  6a5c275f).
- **Multipath integration tests**: Located in `quinn-proto/src/tests/multipath.rs` with comprehensive test coverage
  (feat: 744a7abb).
- **Open path API tests**: Client-side path opening through quinn API (feat: 128b5a67).

### Interoperability

- **Interop project**: Standalone interoperability testing project at `interop/` for testing against other MPQUIC
  implementations (feat: c87dc06f).
- **ACK Frequency compatibility**: CID rotation properly handles ACK frequency extension interactions (fix: c233770f).

## Implementation Decisions

### Core Design Choices

- **PATH_ACK routing**: ACKs are sent on the path they acknowledge to ensure accurate RTT measurements and similar
  network conditions. May be relaxed in the future to allow cross-path ACKs for faster feedback.
- **Initial path compatibility**: `PathId::INITIAL` (path ID 0) serves as the initial path to maintain backward
  compatibility with single-path QUIC. Single-path connections work without modification.
- **Path opening coordination**: Uses oneshot channels and pending hash maps to manage async path opening and closure
  requests, providing a clean async API with proper error handling.
- **ECN handling**: ECN (Explicit Congestion Notification) enabled by default on new paths (configurable per-path via
  `PathData::sending_ecn`).
- **Independent congestion control**: Each path uses independent congestion controllers rather than coupled algorithms
  (LIA/OLIA). This simplifies implementation and provides better isolation, treating each path as an independent
  connection.
- **Path generation numbers**: Each path maintains a unique generation counter incremented on state changes, enabling
  correct packet tracking across path migrations and rebinding scenarios.

### State Management

- **Path state inheritance**: New paths can inherit congestion control state from previous paths (via
  `PathData::from_previous()`) for smoother transitions during migration.
- **Connection ID per path**: Each path has its own pool of Connection IDs for proper routing (default limit of 5,
  maximum 8). At connection start, PATH_NEW_CONNECTION_ID frames populate CID pools for all paths (even unopened ones).
  The first CID of path ID 0 is retired immediately (security concern) and a new CID is transmitted.
- **Validation strategy**: Server-side paths require explicit PATH_CHALLENGE/PATH_RESPONSE validation to prevent
  amplification attacks. Client-side paths are trusted by default as clients control their own addresses.
- **Resource limits**: Maximum of 8 Connection IDs per path to prevent resource exhaustion. Maximum path ID configured
  via `TransportConfig::max_additional_paths()`.

### Socket Architecture

- **N:N dynamic support**: Multiple sockets per endpoint with runtime addition (`listen()`) and replacement
  (`rebind()`). Each connection tracks available sockets in `SocketRegistry` with active and available socket pools.
- **Socket Registry Pattern**: Internal registry maintains two mappings: (1) `active: FxHashMap<PathId, SocketWrapper>`
  for sockets assigned to paths, (2) `available: FxHashMap<SocketAddr, SocketWrapper>` for sockets ready for future
  paths. Enables efficient socket reuse and lifecycle management.
- **Socket Lifecycle**: Sockets transition through states: Created → Available → Assigned to Path → Released back to
  Available or Released to Endpoint. Release events use `SocketEvent::Lease` and `SocketEvent::Release` for
  coordination.
- **Fair socket polling**: Round-robin rotation across sockets with `socket_rotation_idx` to prevent starvation.
  Starting socket rotates each cycle for fairness (feat: c50872f5).
- **Single WorkLimiter**: One global WorkLimiter manages CPU time (50μs budget) across all sockets, preventing total
  budget violation. Limiter tracks work per cycle and adapts dynamically.
- **SocketWrapper design**: Arc-based wrapper with pointer equality (`Arc::ptr_eq`) for efficient hashing and
  deduplication in socket sets. Same-address checking via `same_address()` method.
- **Per-path I/O polling**: Each path maintains its own `UdpPoller` in
  `io_pollers: FxHashMap<PathId, Pin<Box<dyn UdpPoller>>>` for independent write readiness tracking.

### Packet Scheduling

- **Pluggable architecture**: Trait-based `PacketScheduler` system allowing custom scheduling strategies.
- **Default scheduler**: `MinRTTScheduler` routes packets to the lowest-latency path when multipath is enabled.
- **Available schedulers**: MinRTT (default), RoundRobin (fair distribution), Random (randomized selection).
- **Configuration**: Set via `TransportConfig::packet_scheduler()` with custom implementations supported.

### Error Handling

MPQUIC defines three error types to handle different failure scenarios with appropriate severity levels:

#### PathError

Errors returned from path management APIs like `open_path()`. Most variants allow the connection to continue operating
on remaining paths.

- **MultipathNotNegotiated**: Attempted a multipath operation on a connection where multipath was not enabled during the
  handshake. The multipath extension must be negotiated via transport parameters before any multipath-specific
  operations can be performed. This ensures protocol compliance and prevents operations on single-path connections.
- **ServerNotAllowed**: Server attempted to open a new path. The MPQUIC specification designates path opening as a
  client-initiated operation only. Servers can validate and accept paths opened by clients, but cannot actively open new
  paths themselves. This asymmetric design prevents servers from forcing clients to use network paths the client may not
  support or prefer.
- **MaxPathIdReached(MaxPathIdError)**: Attempted to open a path with an ID exceeding the negotiated maximum path ID
  limit. Contains a `MaxPathIdError` variant indicating whether the local limit, remote limit, or both were exceeded.
  This prevents resource exhaustion and enforces the capacity limits advertised during handshake.
- **RemoteCidsExhausted**: No remote Connection IDs are available for the new path. Each path requires a unique CID for
  proper packet routing. Peers exchange PATH_NEW_CONNECTION_ID frames to populate CID pools for each path. This error
  indicates the peer either hasn't sent CIDs for this path or all available CIDs have been exhausted. The peer should
  send PATH_CIDS_BLOCKED to request more CIDs if needed.
- **ValidationFailed**: Path validation via PATH_CHALLENGE/PATH_RESPONSE mechanism failed. Server-side paths must be
  validated to prevent amplification attacks. When a client opens a path with a new address, the server sends
  PATH_CHALLENGE frames and waits for PATH_RESPONSE to confirm the client controls the claimed address. Validation
  timeout (3x PTO) triggers this error and the path is locally closed. Client-side paths are trusted by default since
  clients control their own addresses.
- **InvalidSequenceNumber**: PATH_STATUS frame contained a sequence number that violates monotonicity. PATH_STATUS
  frames use sequence numbers to handle out-of-order delivery, and each path maintains a sequence counter that must
  increase monotonically. Non-increasing sequence numbers indicate either a protocol violation or replay attack. The
  frame is silently ignored rather than closing the connection, providing resilience against transient network issues.
- **AbandonFailed**: Path closure/abandonment operation failed. Reserved for situations where the path abandonment
  protocol cannot complete successfully.
- **ConnectionLost**: The underlying connection closed while a path operation was in progress. This distinguishes
  connection-level failures from path-specific failures, allowing applications to determine whether to retry path
  operations or abandon the entire connection.
- **Io**: Socket-level I/O error occurred during path operation. Network operations can fail due to operating system
  errors, socket closure, or network unavailability. In the N:N socket architecture, I/O errors on one socket don't
  necessarily affect other paths.
- **NotFound**: Referenced path does not exist. Returned when querying or operating on a path ID that doesn't exist in
  the connection's path map. Handles race conditions where paths are closed concurrently with queries, providing a clear
  error rather than panicking.

#### MaxPathIdError

Specialized error distinguishing which peer's path ID limit was exceeded. Used by `PathError::MaxPathIdReached` (feat:
6a5c275f).

- **Local**: Local endpoint's maximum path ID limit was reached. The local endpoint configures its limit via
  `TransportConfig::max_additional_paths()`, representing local resource capacity for managing concurrent paths. Can be
  increased dynamically via `Connection::set_max_path_id()` if more capacity becomes available.
- **Remote**: Remote peer's maximum path ID limit was reached. The peer advertises its limit via transport parameters
  during handshake, representing the peer's capacity to handle concurrent paths. Cannot be resolved locally - requires
  the peer to send a MAX_PATH_ID frame to increase its limit. When this error occurs, a PATH_BLOCKED frame is sent to
  signal that we're waiting for increased capacity, and the application receives a `PathEvent::Blocked` event.
- **Both**: Both local and remote maximum path ID limits were reached simultaneously. This is the most constrained
  scenario, requiring coordination from both sides to resolve. A PATH_BLOCKED frame is sent to the peer, and the local
  endpoint should consider increasing its own limit or closing existing paths before opening new ones.

#### ClosePathError

Errors specific to path closure operations.

- **AlreadyClosed**: Attempted to close a path that is already closed or never existed. This occurs when a path is in
  the abandoned paths set or the path ID exceeds the negotiated maximum. When received as a PATH_ABANDON response from
  the peer, this is treated as normal confirmation rather than an error. Idempotent closure semantics make the protocol
  more robust against duplicate closure requests.
- **LastPath**: Attempted to close the last remaining path in the connection. A QUIC connection requires at least one
  active path to function. Closing the last path would leave the connection without any means of communication. When the
  peer sends PATH_ABANDON for the last path, the connection is closed with `TransportError::PROTOCOL_VIOLATION` and
  reason "cannot abandon last remaining path". Applications should use connection close APIs to intentionally terminate
  connections.

#### Protocol Violations

Certain frame validation errors trigger `TransportError::PROTOCOL_VIOLATION` and immediately close the connection (feat:
cad1bf3d):

- **Path ID exceeds maximum**: Receiving PATH_ABANDON, PATH_STATUS, PATHS_BLOCKED, or PATH_CIDS_BLOCKED frames with a
  path_id field exceeding the local maximum path ID. The peer must respect the maximum path ID advertised during
  handshake; violating this indicates a protocol implementation bug or malicious behavior.
- **Unknown path ID**: Receiving PATH_STATUS for a path that doesn't exist in the path map. Cannot update status for a
  path that hasn't been opened, indicating either a peer implementation bug or manipulation of non-existent path state.
- **Non-monotonic MAX_PATH_ID**: Receiving MAX_PATH_ID frame with a value lower than the current remote maximum path ID.
  MAX_PATH_ID must be monotonically increasing; decreasing the limit would invalidate existing paths and create
  undefined state.
- **Invalid next_sequence**: Receiving PATH_CIDS_BLOCKED with next_sequence exceeding the local sequence counter. The
  next_sequence field indicates which CID sequence number the peer expects next and cannot exceed what was actually
  sent. Per RFC draft-ietf-quic-multipath-15#section-4.7, this represents serious protocol state desynchronization.
- **Last path abandonment**: When the peer attempts to abandon the last remaining path, the connection is closed with
  PROTOCOL_VIOLATION rather than allowing an inoperable connection state.

#### Error Handling Strategy

- **Graceful degradation**: Path-level errors emit `PathEvent` notifications (LocallyClosed, Closed, Blocked) and the
  connection continues operating on remaining paths. Only protocol violations, last path closure, or connection-level
  errors close the entire connection.
- **Event propagation**: Applications monitor path events via the `PathEvent` system and implement policy decisions such
  as retrying path opening, increasing max_path_id limits, closing unused paths, or notifying users.
- **Timeout handling**: Path validation has a timeout of 3x PTO (Probe Timeout). Path abandonment confirmation also uses
  a timeout of 3x PTO; if confirmation never arrives, local state is dropped to avoid undefined path state (feat:
  5f83218f, 4b06b0f7).

### Path Events

MPQUIC provides a comprehensive event system for monitoring path lifecycle and state changes. Applications receive
`PathEvent` notifications through the connection's event queue, enabling policy decisions and monitoring.

#### Event Types

- **Opened** (_server-only_): Server received a path opening request from a client. Emitted when the server receives the
  first packet on a new path from the client, indicating the client wants to use this network path. Contains the path ID
  and the local address on which the path was opened. This event is server-side only since only clients can initiate
  path opening. The server can then decide whether to accept the path or ignore it based on its policies.

- **Validated** (_both_): A path has completed validation and is ready for use. Emitted after successful PATH_CHALLENGE/
  PATH_RESPONSE exchange. For server-side paths, this confirms the client controls the claimed address and the path is
  safe to use without amplification attack risk. For client-side paths, this indicates the server has acknowledged the
  path. Once validated, the path can be used for data transmission and will be considered by the packet scheduler.

- **Closed** (_both_): A path has been closed by the peer. Emitted when receiving a PATH_ABANDON frame from the peer,
  indicating they have terminated the path. Contains the path ID and the error code supplied by the peer explaining the
  closure reason. The connection continues operating on remaining paths. Applications can use this event to update UI,
  adjust scheduling policies, or attempt to open replacement paths.

- **LocallyClosed** (_both_): A path was closed locally due to an error. Emitted when the local endpoint closes a path
  due to validation failure, timeout, or other error conditions. Contains the path ID and the specific `PathError` that
  triggered closure. Unlike `Closed` (which indicates peer-initiated closure), this represents a local decision to
  abandon the path. The path state is not immediately removed; it waits for peer confirmation or timeout.

- **Abandoned** (_both_): All remaining state for a path has been removed. Emitted after a path has been closed (either
  locally or by peer) and all cleanup is complete. This is the final event in a path's lifecycle. Contains the path ID
  and final `PathStats` with metrics like total bytes sent/received, RTT, congestion window, etc. Once abandoned, the
  path ID can be reused for new paths. Applications should use this event to collect final statistics and release any
  path-specific resources.

- **RemoteStatus** (_both_): The remote peer changed the path's status (Available or Backup). Emitted when receiving a
  PATH_STATUS frame from the peer. Contains the path ID and the new status set by the remote. The local status is NOT
  automatically changed; applications must explicitly call `set_path_status()` if they want to match the remote's
  preference. This design gives applications control over scheduling policies rather than automatically following peer
  suggestions. For example, an application might keep all paths as Available regardless of peer preference, or might
  implement complex policies based on network conditions.

- **Blocked** (_both_): The peer tried to open a new path but was blocked due to max path ID limit. Emitted when
  receiving a PATHS_BLOCKED frame, indicating the peer wants to open more paths but has reached the local endpoint's
  advertised maximum path ID limit. Contains the current max_path_id. This event should happens on server-side only
  since only clients can open paths, but this is not enforced. Applications can respond by calling `set_max_path_id()`
  to increase the limit if more capacity is available, or can leave the limit unchanged to reject additional paths.
  TODO: Notify the application.

- **Migrated** (_client-only_): A path's address has changed due to NAT rebinding or network change. Emitted when the
  client has received the first packet that is not a probing one, meaning the path validation from the server was
  successful. Contains the previous remote address and the new remote address. The path continues operating with the new
  address. Applications can use this to update address displays or adjust policies based on the new network
  characteristics.

#### Event Usage Patterns

Applications poll events from the connection using `Connection::poll_events()` or iterate through events returned by I/O
operations. Path events are distinguished by the `Event::Path(PathEvent)` variant.

**Monitoring path lifecycle**:

- Track `Opened` (iff server) → `Validated` → `Closed` → `Abandoned` progression
- Collect statistics from `Abandoned` events for analytics
- Implement automatic path recovery by opening new paths on `Closed` events

#### Event Guarantees

- **Ordering**: Events for a single path are delivered in the order they occur. Events for different paths may be
  interleaved.
- **Delivery**: All path events are reliably delivered to the application. No events are dropped.
- **Lifecycle**: Every path that reaches `Validated` will eventually emit either `Closed` or `LocallyClosed`, followed
  by `Abandoned`.

### Internal Events

MPQUIC uses internal event systems for coordination between the endpoint, connections, and socket management layers.
These events are not directly exposed to applications but are essential for the N:N dynamic socket architecture.

#### SocketEvent

Internal events managing socket lifecycle between connections and the endpoint (`quinn` one-way from connection to
endpoint). Used for dynamic socket leasing/releasing in the N:N architecture.

- **Lease(SocketWrapper)**: A connection has leased a socket from the endpoint for a new path. Emitted when a path is
  opened and needs a socket for communication. The socket is moved from the endpoint's available pool to the
  connection's socket registry. The endpoint tracks leased sockets to prevent them from being used by other connections.
  When paths are opened via `open_path()`, the connection requests a socket matching the desired local address, and if
  available, the endpoint leases it to the connection.

- **Release(SocketAddr)**: A connection has released a socket back to the endpoint. Emitted when a path is abandoned or
  migrated to a different address. The socket becomes available for reuse by other paths on the same or different
  connections. This enables efficient socket reuse across the endpoint. When a path closes (`PathEvent::Abandoned`), the
  associated socket is released back to the endpoint's available pool. The release mechanism allows dynamic socket
  allocation without requiring upfront socket assignment. If no more connections need the socket, the endpoint can close
  it to free resources (should happen only after a rebind as the sockets go as `available` rather than being fully
  freed).

#### ConnectionEvent

Internal events sent from the endpoint to connections for socket management operations (`quinn` one-way).

- **Rebind { prev_addr, socket }**: The endpoint has replaced a socket at a specific address. Emitted when
  `Endpoint::rebind()` is called to replace an existing socket. All connections using paths with the old socket must
  update to use the new socket. The connection's socket registry updates all paths that were using the socket at
  `prev_addr` to use the new `socket`. I/O pollers for affected paths are recreated with the new socket. This enables
  zero-downtime socket replacement for scenarios like address changes or socket upgrades without disrupting active
  connections.

- **Bind(SocketWrapper)**: The endpoint has added a new socket via `listen()`. Emitted when `Endpoint::listen()` is
  called to add a new listening socket at runtime. All active connections are notified so they can add the socket to
  their available socket pools. Future paths can use this socket for communication. This enables dynamic socket addition
  without closing/reopening connections. Applications can call `listen()` to add sockets for new network interfaces or
  addresses, and existing connections automatically gain the ability to open paths using the new sockets.

#### EndpointEvent

Internal events sent from connections to the endpoint for connection lifecycle and resource management (`quinn-proto`
one-way).

- **Drained**: The connection has been fully drained and will no longer emit events. Emitted when a connection reaches
  its final state (closed, all data flushed, all timers expired). This is the last event a connection will emit. The
  endpoint uses this to clean up connection-related state, remove connection from routing tables, and free resources.
  When a connection is dropped by the application, it emits this event to ensure proper cleanup. The endpoint can safely
  deallocate all state associated with the connection's handle.

- **ResetToken(PathId, SocketAddr, ResetToken)**: The reset token for a path has been updated. Emitted when a path's
  active Connection ID changes, since each CID has an associated stateless reset token. Contains the path ID, socket
  address, and new reset token. The endpoint updates its reset token mapping to enable proper stateless reset handling.
  When the endpoint receives a packet matching a reset token, it can generate a stateless reset response without
  connection state. Per-path reset tokens enable correct reset behavior in multipath scenarios where different paths may
  use different CIDs.

- **NeedIdentifiers(Instant, PathId, u64)**: The connection needs more Connection IDs for a specific path. Emitted when
  the connection's local CID pool for a path is running low or when a peer sends PATH_CIDS_BLOCKED. Contains the
  timestamp, path ID, and number of CIDs needed. The endpoint generates new CIDs using its `ConnectionIdGenerator` and
  sends them to the connection via PATH_NEW_CONNECTION_ID frames. This maintains a sufficient pool of CIDs for rotation
  and ensures paths don't run out of identifiers. CID generation is handled at the endpoint level since the endpoint
  owns the ID generator and routing tables.

- **RetireConnectionId(Instant, PathId, u64, bool)**: Stop routing a specific Connection ID sequence number to the
  connection. Emitted when a connection retires a CID after receiving PATH_RETIRE_CONNECTION_ID from the peer. Contains
  timestamp, path ID, sequence number, and a boolean indicating whether a new CID should be issued. The endpoint removes
  the CID from its routing table so future packets with that CID are not routed to this connection. If the boolean is
  true, the endpoint generates a replacement CID to maintain the pool size. CID retirement is critical for security
  (regularly rotating IDs) and for cleanup when paths close.

- **ClosePath(PathId)**: A path has been fully closed and its resources should be released. Emitted after a path reaches
  the abandoned state and all cleanup is complete. The endpoint can release path-specific resources like socket leases,
  CID mappings, and reset tokens. This event complements `PathEvent::Abandoned` (which goes to the application) by
  triggering endpoint-level cleanup. When the endpoint receives this event, it removes the path's CID mappings from
  routing tables and marks associated sockets as available for reuse.

## TODO Features

### Advanced Packet Scheduling

- **Weighted Fair Queuing**: Proportional bandwidth allocation across paths based on configurable weights.
- **Adaptive Scheduling**: Dynamic strategy selection based on real-time path conditions (RTT, loss rate, throughput).
- **Application-Controlled Scheduling**: Custom priority hints per packet or stream, allowing application-layer policy.
- **Deadline-Aware Scheduling**: Consider latency requirements when selecting paths for time-sensitive traffic.
- **Load balancing with bandwidth estimation**: Dynamic traffic distribution based on estimated available bandwidth per
  path (requires bandwidth estimation algorithm).

### Socket Support Enhancements

- **Automatic socket discovery**: Detect new network interfaces at runtime and make them available for path opening.
- **Socket affinity**: Pin specific paths to specific sockets for consistent routing and QoS requirements.

### Connection Migration

- **Seamless path switching**: Zero-RTT promotion of backup paths to primary status during active connections without
  interruption.
- **Proactive migration**: Anticipate path degradation and migrate before failure occurs.
- **Migration policies**: Configurable user-defined rules for when and how to migrate (e.g., prefer WiFi over cellular,
  migrate on quality threshold).

### Advanced Path Management

- **Path Status**: For now, there is still no distinction in the scheduling between Available and Backup paths.
- **Dynamic path ranking**: Real-time assessment and scoring based on RTT, loss rate, bandwidth, and jitter.
- **Automatic path discovery**: Probe for additional available network paths as new interfaces become available.
  Intelligent keep-alive for backup paths to prevent idle timeout while minimizing overhead.
- **Path quality metrics**: Expose comprehensive monitoring of path performance characteristics via extended `PathStats`
  (historical trends, moving averages, percentiles).
- **Path Idle Timeout**: Configurable per-path idle timeouts to close unused paths after a period of inactivity. Or
  another strategy: after a timeout, probe the path. But no keep-alive seems better for power consumption.

### Performance Optimizations

- **Zero-copy operations**: Minimize memory allocation during path switching by investigating iroh's `TransmitBuf` or
  similar approaches.
- **Scheduler performance**: Reduce scheduling overhead for high-throughput scenarios with fast-path optimizations.
- **Memory efficiency**: Reduce per-path memory footprint to support larger numbers of concurrent paths.
- **Coupled Congestion Control**: Implement coupled algorithms (LIA, OLIA) as alternative to independent per-path CCAs
  for better TCP-friendliness in specific scenarios.
- **Ack Frequency extension**: Full compatibility with MPQUIC-aware acknowledgment frequency extension for optimized ACK
  strategies.

### Testing & Validation

- **Performance benchmarks**: Quantified comparison against single-path QUIC under various network conditions (latency,
  bandwidth, loss rates).
- **Stress testing**: Many concurrent paths, rapid path switching, high packet rates.
- **Failure injection**: Systematic testing of path failures, packet loss, reordering, timeouts.
- **Fuzzing**: Security testing of multipath-specific code paths and frame parsing.

### Application Notifications

- **Path event exposure**: Expose `RemoteStatus`, `Blocked`, and `Abandoned` path events to the application layer for
  policy decisions and monitoring. Currently these events are handled internally but not surfaced through the public
  API.
- **Event polling API**: Extend `Connection` with an event polling mechanism (e.g., `poll_path_events()` or similar)
  allowing applications to receive and react to path lifecycle events asynchronously.
- **Callback registration**: Alternative or complementary approach allowing applications to register event handlers for
  specific path events without explicit polling.
