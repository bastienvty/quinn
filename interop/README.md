# Quinn Multipath QUIC Interoperability Testing Client

A comprehensive command-line tool that tests Quinn's multipath QUIC implementation against other QUIC libraries by
running standardized interoperability tests.

## Features Tested

### Core Features (HVDC)

| Code  | Feature         | Description                                                                                |
| ----- | --------------- | ------------------------------------------------------------------------------------------ |
| **H** | Handshake       | Handshake completes with successful negotiation of `enable_multipath` transport parameter  |
| **V** | Path Validation | Client sends PATH_CHALLENGE frame to open a new path and server replies with PATH_RESPONSE |
| **D** | Send Data       | Stream data sent on all paths; ACK_MP frames are sent and processed                        |
| **C** | Path Close      | Client closes a path with PATH_ABANDON frame                                               |

### Optional Features (ISURAM)

| Code  | Feature           | Description                                                                                                                                                                                                                                                             |
| ----- | ----------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **I** | CID Change        | Server offers new CIDs to client in advance; client uses new server CID on one path                                                                                                                                                                                     |
| **S** | Path Status       | Client sends PATH_STANDBY and PATH_AVAILABLE frames                                                                                                                                                                                                                     |
| **U** | Key Update        | One endpoint updates keys and sends at least one packet with new key on all active paths                                                                                                                                                                                |
| **R** | CID Retirement    | One endpoint sends RETIRE_CONNECTION_ID for an active path                                                                                                                                                                                                              |
| **A** | Multipath ACK     | One endpoint sends data and other sends ACK randomly on all paths independent of where data is received                                                                                                                                                                 |
| **M** | Migration         | Change CID and 4-tuple (e.g., port) on an existing path                                                                                                                                                                                                                 |
| **B** | Paths Blocked     | Server configures a path limitation of two paths, client is configured to open three or more paths. When unable to open requested number of paths it sends PATHS_BLOCKED and server logs or increases number of paths by announcing more using PATH_NEW_CONNECTION_IDS. |
| **L** | Path CIDs Blocked | A sender can send a PATH_CIDS_BLOCKED frame (type=0x15228c0e) when it wishes to open a path with a valid Path ID or change the CID on an established path but is unable to do so because there are no unused connection IDs available for the corresponding Path ID.    |

## Quick Start

### Build

```bash
cd interop
cargo build --release
```

### List Available Servers

```bash
cargo run --bin interop-client -- --list-servers
```

### Run Tests

```bash
# Test all features against quiche
cargo run --bin interop-client -- --server quiche

# Test core features only
cargo run --bin interop-client -- --server quiche --features H,V,D,C

# Test against other servers
cargo run --bin interop-client -- --server aioquic
cargo run --bin interop-client -- --server xquic
cargo run --bin interop-client -- --server picoquic
cargo run --bin interop-client -- --server rask
```

### Advanced Options

```bash
# Verbose logging
cargo run --bin interop-client -- --server quiche --verbose

# Custom server
cargo run --bin interop-client -- --server quiche --addr custom.server.com --port 8443

# JSON output (for CI/CD)
cargo run --bin interop-client -- --server quiche --json

# Accept invalid certificates (testing only!)
cargo run --bin interop-client -- --server quiche --insecure

# Enable TLS key logging
export SSLKEYLOGFILE=keylog.txt
cargo run --bin interop-client -- --server quiche --keylog
```

## Pre-configured Servers

| Server       | Host                       | Port  | Draft       | Features  | Language |
| ------------ | -------------------------- | ----- | ----------- | --------- | -------- |
| **quiche**   | interop.multipath-quic.org | 8530  | draft-12    | HVDCISRA  | Rust     |
| **aioquic**  | 129.192.71.103             | 4433  | draft-12    | HVDCISUAR | Python   |
| **xquic**    | test.xquic.com             | 18001 | draft-09/10 | HDVACS    | C        |
| **picoquic** | test.privateoctopus.com    | 4433  | -           | -         | C        |
| **rask**     | tnm002.verkstad.net        | 30000 | draft-11    | -         | Rust     |

### Quiche Server Details

**Endpoint:** interop.multipath-quic.org:8530 **ALPN:** h3 (HTTP/3), hq-interop (HTTP/0.9) **Transport Parameter:**
0x0f739bbc1b666d0c (draft-12) **Supported Features:** HVDCISRA **Contact:** Quentin De Coninck
<quentin.deconinck@umons.ac.be>

**Available Test Files:**

- `/CODEOWNERS` - Small text file
- `/20MB`, `/100MB`, `/400MB`, `/800MB` - Large files for data transfer testing

### Other Servers

**aioquic** (Ericsson extension)

- Python implementation using asyncio
- Supports: `GET /{n}` to return n bytes

**xquic** (Alibaba)

- C implementation
- Alternative: 129.192.83.242:4431
- Supports: `GET /{n}` to get n bytes (all octets set to 'D')
- GitHub: https://github.com/alibaba/xquic

**picoquic** (private-octopus)

- Small C implementation using PicoTLS
- Logs: https://test.privateoctopus.com/
- Alternative port 4434 for retry testing

**rask** (Ericsson)

- Research-focused Rust implementation
- Contact: Michael Eriksson <michael.eriksson@ericsson.com>
- Supports: `GET /{n}`, `POST /discard`, `POST /echo`
- Alternative port 30001 for draft-09/10

## Example Output

```
═══════════════════════════════════════════════════
  MULTIPATH QUIC INTEROPERABILITY TEST RESULTS
═══════════════════════════════════════════════════

Core Features (HVDC):

  ✓ [H] Handshake (0.00s)
      Handshake completed. Remote: [2600:1f18:2310:d230:5103:7d9e:7d75:374f]:4433

  ✓ [V] Path Validation (0.12s)
      Path validation succeeded. Opened path from [::]:59624 to [2600:1f18:2310:d230:5103:7d9e:7d75:374f]:4433.

  ✓ [D] Send Data (0.82s)
      Sent data on multiple paths. Received 1000000 bytes

  ✓ [C] Path Close (0.41s)
      Path closed with PATH_ABANDON. Connection still functional, received 386 bytes


Optional Features (ISURAMPLB):

  ✓ [I] CID Change (0.11s)
      CID change test completed. Received 386 bytes

  ✗ [A] Multipath ACK (0.00s)
      Error: I did not figure out how to test this yet

  ✗ [R] CID Retirement (0.00s)
      Error: CID retirement API not yet exposed in Quinn

  ✓ [S] Path Status (0.20s)
      Set path 1 status to PATH_STATUS_BACKUP and AVAILABLE successfully

  ✓ [U] Key Update (1.00s)
      Key update sent on all paths successfully

  ✓ [M] Migration (1.69s)
      Migration successful. Received 386 bytes after migration to [::]:45252 from [::]:59624

  ✗ [B] Paths Blocked (0.00s)
      Error: PATHS_BLOCKED frame not tested yet

  ✗ [L] Path CIDs Blocked (0.00s)
      Error: PATH_CIDS_BLOCKED frame not tested yet


═══════════════════════════════════════════════════
  SUMMARY
═══════════════════════════════════════════════════

  Total tests:  12
  Passed:       8
  Failed:       4

  Supported Features: HVIDSUMC

  ⚠ Some tests failed - see details above
═══════════════════════════════════════════════════
```

## Project Structure

```
interop/
├── Cargo.toml          # Dependencies and build configuration
├── README.md           # This file
└── src/
    ├── main.rs         # CLI entry point and argument parsing
    ├── servers.rs      # Server configurations
    ├── tests.rs        # Test implementations
    └── reporter.rs     # Result reporting (console and JSON)
```

## Adding New Servers

To add a server to the `Server` enum in `src/servers.rs`:

1. **Add enum variant:**

```rust
pub enum Server {
    Quiche,
    Aioquic,
    MyServer,  // NEW
}
```

2. **Add to all match statements:**

```rust
pub fn name(&self) -> &'static str {
    match self {
        Server::Quiche => "quiche",
        Server::MyServer => "myserver",  // NEW
    }
}

pub fn host(&self) -> &'static str {
    match self {
        Server::Quiche => "interop.multipath-quic.org",
        Server::MyServer => "my-server.example.com",  // NEW
    }
}

// ... repeat for port(), alpn_protocols(), description(), etc.
```

3. **Add to `all()` method:**

```rust
pub fn all() -> Vec<Self> {
    vec![Server::Quiche, Server::Aioquic, Server::MyServer]
}
```

The compiler will help you find all places that need updates via exhaustive match checking.

## Adding New Tests

To add a new feature test:

1. Add feature to `FeatureTest` enum in `src/tests.rs`
2. Implement test method (e.g., `test_my_feature()`)
3. Add to match statement in `run_test()`
4. Update documentation
