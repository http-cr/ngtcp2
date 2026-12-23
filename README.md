# ngtcp2

Crystal bindings for [ngtcp2](https://github.com/ngtcp2/ngtcp2) - a pure QUIC protocol implementation.

## Overview

ngtcp2 is a high-performance QUIC protocol implementation written in C. This shard provides Crystal bindings with a high-level, idiomatic API that wraps the low-level C library while maintaining safety and ease of use.

**QUIC** is a modern transport protocol designed as a replacement for TCP+TLS, offering:
- Reduced connection establishment latency (0-RTT and 1-RTT handshakes)
- Improved multiplexing without head-of-line blocking
- Built-in encryption (via TLS 1.3)
- Connection migration support
- Better congestion control

## System Requirements

This library uses **smart detection** to automatically use system libraries when available, or build bundled libraries as needed.

### Minimum Requirements

- **OpenSSL 3.0+** - For TLS 1.3 support
- **CMake** (only if building bundled libraries)
- **Git** (only if building bundled libraries)

### How It Works

The postinstall script automatically detects your system configuration:

1. **OpenSSL Detection**
   - If OpenSSL >= 3.5 (including OpenSSL 4.x, with native QUIC support) → Uses system OpenSSL
   - If OpenSSL < 3.5 → Builds static OpenSSL 3.6.0 for ngtcp2 only
   - *Note:* Static OpenSSL is embedded into the shared `libngtcp2_crypto_ossl` and coexists safely with Crystal's dynamic OpenSSL

2. **ngtcp2 Detection**
   - If system ngtcp2 >= 1.0 is found → Uses system libraries
   - Otherwise → Builds shared ngtcp2 v1.27.0 (linked via rpath)

### Supported Platforms

#### Works Out-of-the-Box (OpenSSL 3.5+ / 4.x)
- **macOS**: `brew install libngtcp2 openssl` (or `openssl@3`)
- **Debian 13 (Trixie)+**: Built-in OpenSSL 3.5+
- **Ubuntu 25.04+ / Fedora / Arch**: Built-in OpenSSL 3.5+ / 4.x

#### Works with Static OpenSSL Fallback (OpenSSL 3.0–3.4)
- **Ubuntu 22.04 / 24.04 LTS**: Builds static OpenSSL 3.6
- **Debian 12 (Bookworm)**: Builds static OpenSSL 3.6
- Any system with OpenSSL 3.0+ → Automatically builds what's needed

## Installation

1. Add the dependency to your `shard.yml`:

   ```yaml
   dependencies:
     ngtcp2:
       github: http-cr/ngtcp2
   ```

2. Run `shards install`

   The postinstall script will automatically:
   - Detect available system libraries
   - Build only what's missing (if any)
   - Configure Crystal to link correctly at compile time
   - Create `ext/build-config` with detection results

3. **That's it!** The library works regardless of your system configuration.

## Usage

```crystal
require "ngtcp2"

# Create connection ID
dcid = Ngtcp2::ConnectionID.random
scid = Ngtcp2::ConnectionID.random

# Setup path storage for network addresses
path = Ngtcp2::PathStorage.new
# Configure local/remote addresses on path...

# Configure settings
settings = Ngtcp2::Settings.new
# Use a monotonic timestamp reference point
reference = Time.instant
settings.initial_timestamp((Time.instant - reference).total_nanoseconds.to_u64)

# Configure transport parameters
params = Ngtcp2::TransportParams.new
params.max_data(1024 * 1024)
params.max_streams_bidi(100)

# Setup callbacks
callbacks = Ngtcp2::Callbacks.new(:client)
  .on_recv_stream_data do |conn, flags, stream_id, offset, data, stream_user_data|
    # Handle received stream data
    puts "Received #{data.size} bytes on stream #{stream_id}"
  end

# Create connection
connection = Ngtcp2::Connection.client_new(
  dcid: dcid,
  scid: scid,
  path: path.path,
  version: Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1,
  callbacks: callbacks,
  settings: settings,
  transport_params: params
)

# Open a stream
stream = connection.open_bidi_stream

# Send data on stream
message = "Hello, QUIC!".to_slice
data = Ngtcp2::Vec.from_slices([message])
packet_buffer = Bytes.new(1200)  # MTU-sized buffer for outgoing packets

written, data_written = stream.write(
  path: path,
  buffer: packet_buffer,
  data: data,
  flags: 0_u32,
  timestamp: (Time.instant - reference).total_nanoseconds.to_u64
)

# Clean up
stream.shutdown
connection.destroy
```

### High-Level CryptoContext API

For easier setup with TLS integration:

```crystal
require "ngtcp2"
require "openssl"

# Create SSL context
ssl_ctx = OpenSSL::SSL::Context::Client.new
ssl_ctx.alpn_protocols = ["h3"]
# Configure ssl_ctx...

# Create crypto context (handles SSL + crypto setup)
crypto_ctx = Ngtcp2::CryptoContext.client(ssl_ctx, hostname: "example.com")

# Create connection (simplified)
# ... setup callbacks, settings, params as above ...
connection = Ngtcp2::Connection.client_new(
  dcid: dcid,
  scid: scid,
  path: path.path,
  version: Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1,
  callbacks: callbacks,
  settings: settings,
  transport_params: params
)

# Link crypto context to connection
crypto_ctx.connection_handle = connection.to_unsafe.as(Pointer(Void))
connection.tls_native_handle = crypto_ctx.to_unsafe
```

## Features

### Core Components

- **Connection** - QUIC connection lifecycle management
- **Stream** - Bidirectional and unidirectional stream operations
- **Callbacks** - Flexible callback system for handling QUIC events
- **Settings** - QUIC connection settings (congestion control, timeouts, etc.)
- **TransportParams** - QUIC transport parameters negotiation
- **PathStorage** - Network path management for connection migration

### Crypto Integration

- **SSL** - OpenSSL wrapper for TLS 1.3 integration
- **CryptoContext** - High-level crypto context orchestration
- **CryptoToken** - Token generation and verification (Retry, Regular)
- **CryptoUtils** - Crypto utility functions for QUIC
- **Session** - TLS session management

### Utilities

- **ConnectionID** - QUIC connection ID generation and management
- **PacketInfo** - ECN and packet metadata
- **Error** - Type-safe error handling with specific exception classes
- **Vec** - Zero-copy data buffer handling

### Error Handling

The library provides typed exceptions for different error categories via `Ngtcp2::Error.check!`:

```crystal
begin
  rv = connection.read_packet(path, packet_data, timestamp)
  Ngtcp2::Error.check!(rv, "read_packet")
rescue ex : Ngtcp2::CryptoError
  puts "Crypto error: #{ex.message}"
rescue ex : Ngtcp2::FlowControlError
  puts "Flow control error: #{ex.message}"
rescue ex : Ngtcp2::StreamError
  puts "Stream error: #{ex.message}"
rescue ex : Ngtcp2::ProtocolError
  puts "Protocol violation: #{ex.message}"
rescue ex : Ngtcp2::Error
  puts "General ngtcp2 error: #{ex.message} (fatal: #{ex.fatal?})"
end
```

### Logging

The library uses Crystal's `Log` module for structured logging. Configure logging per-class:

```crystal
Log.setup do |c|
  c.bind "ngtcp2.*", :debug, Log::IOBackend.new
  c.bind "ngtcp2.connection", :info, Log::IOBackend.new
  c.bind "ngtcp2.stream", :debug, Log::IOBackend.new
end
```

## API Documentation

The library provides comprehensive documentation in the source code. Generate API docs with:

```bash
crystal docs
```

Then open `docs/index.html` in your browser.

## Development

### Setup

```bash
# Install dependencies (note: postinstall won't run for main project)
shards install

# Build required libraries (run manually for local development)
./scripts/build-ngtcp2.sh

# Check what was detected
cat ext/build-config

# Run tests
crystal spec

# Run linter
crystal tool format --check

# Format code
crystal tool format
```

### Build Configuration

The `ext/build-config` file is auto-generated and contains:
- `OPENSSL_STATIC=true/false` - Whether static OpenSSL was built
- `NGTCP2_STATIC=true/false` - Whether bundled shared ngtcp2 was built
- Path information for bundled libraries (if built)

This file is read at compile time to determine which libraries to link.

### Running Tests

The test suite covers:
- FFI bindings validation
- Wrapper class behavior
- Error handling
- Memory management
- Callback dispatch

```bash
crystal spec
```

### Project Structure

```
src/
  ngtcp2/
    lib_ngtcp2.cr        # Low-level FFI bindings to libngtcp2
    lib_crypto_ossl.cr   # OpenSSL crypto bindings
    lib_ssl_ext.cr       # SSL extension bindings
    connection.cr        # Connection wrapper
    stream.cr            # Stream wrapper
    callbacks.cr         # Callback dispatch system
    settings.cr          # Settings wrapper
    transport_params.cr  # Transport parameters
    ssl.cr               # SSL wrapper
    crypto_context.cr    # Crypto context management
    crypto_token.cr      # Token generation/verification
    crypto_utils.cr      # Crypto utilities
    error.cr             # Error types and handling
    connection_id.cr     # Connection ID management
    packet_info.cr       # Packet metadata and ECN
    connection_info.cr   # Connection statistics
    preferred_address.cr # Preferred address support
    version_info.cr      # Version negotiation
    path_storage.cr      # Network path storage
    packet.cr            # Packet handling
    vec.cr               # Data buffer wrapper
    ...
spec/
  ngtcp2/              # Test suite
    *_spec.cr
```

## Performance Considerations

- The library uses lazy logging with block syntax to avoid string allocation when logging is disabled
- Callbacks are boxed/unboxed using `Memory.box`/`Memory.unbox` for safe FFI interaction
- Zero-copy operations where possible using `Vec` for data buffers
- Finalizers ensure proper cleanup of C resources on garbage collection

## Contributing

1. Fork it (<https://github.com/http-cr/ngtcp2/fork>)
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Write tests for your changes
4. Ensure all tests pass (`crystal spec`)
5. Format your code (`crystal tool format`)
6. Commit your changes (`git commit -am 'Add some feature'`)
7. Push to the branch (`git push origin my-new-feature`)
8. Create a new Pull Request

## Contributors

- [Stephen Belanger](https://github.com/Qard) - creator and maintainer

## License

MIT License - see [LICENSE](LICENSE) file for details.

## Acknowledgments

- [ngtcp2](https://github.com/ngtcp2/ngtcp2) - The underlying C library
- [nghttp3](https://github.com/ngtcp2/nghttp3) - HTTP/3 implementation (future integration)

## Resources

- [QUIC RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) - QUIC Protocol Specification
- [ngtcp2 Documentation](https://nghttp2.org/ngtcp2/) - Upstream library documentation
- [QUIC Working Group](https://quicwg.org/) - IETF QUIC standardization
