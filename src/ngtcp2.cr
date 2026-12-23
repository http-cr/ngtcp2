require "log"
require "socket"
require "./ngtcp2/crypto/openssl_ext" # Load OpenSSL extensions early

# Crystal bindings for ngtcp2 - a pure QUIC protocol implementation.
#
# This library provides high-level, idiomatic Crystal bindings to the
# [ngtcp2](https://github.com/ngtcp2/ngtcp2) C library, enabling you to
# build QUIC clients and servers with full access to the protocol's features.
#
# ## What is QUIC?
#
# QUIC is a modern transport protocol designed as a replacement for TCP+TLS, offering:
# - Reduced connection establishment latency (0-RTT and 1-RTT handshakes)
# - Improved multiplexing without head-of-line blocking
# - Built-in encryption (via TLS 1.3)
# - Connection migration support
# - Better congestion control
#
# ## Key Classes
#
# ### Core Connection Management
# - `Connection` - QUIC connection lifecycle management (client and server)
# - `Stream` - Bidirectional and unidirectional stream operations
# - `Callbacks` - Flexible callback system for handling QUIC events
#
# ### Configuration
# - `Settings` - QUIC connection settings (congestion control, timeouts, etc.)
# - `TransportParams` - QUIC transport parameters negotiation
# - `PathStorage` - Network path management for connection migration
#
# ### Crypto Integration
# - `CryptoContext` - High-level crypto context orchestration with OpenSSL
# - `SSL` - OpenSSL wrapper for TLS 1.3 integration
# - `CryptoToken` - Token generation and verification (Retry, Regular)
#
# ### Utilities
# - `ConnectionID` - QUIC connection ID generation and management
# - `PacketInfo` - ECN and packet metadata
# - `Vec` - Zero-copy data buffer handling
# - `Error` - Type-safe error handling with specific exception classes
#
# ## Quick Start Example
#
# ### Client Example
#
# ```
# require "ngtcp2"
# require "openssl"
#
# # Create connection IDs
# dcid = Ngtcp2::ConnectionID.random
# scid = Ngtcp2::ConnectionID.random
#
# # Setup network path
# path = Ngtcp2::PathStorage.new
# path.local.from_sockaddr(local_addr)
# path.remote.from_sockaddr(remote_addr)
#
# # Configure connection settings
# settings = Ngtcp2::Settings.new
# reference = Time.instant
# settings.initial_timestamp((Time.instant - reference).total_nanoseconds.to_u64)
#
# # Configure transport parameters
# params = Ngtcp2::TransportParams.new
# params.max_data(1024 * 1024)
# params.max_streams_bidi(100)
# params.max_streams_uni(100)
#
# # Setup callbacks to handle QUIC events
# callbacks = Ngtcp2::Callbacks.new(:client)
#   .on_recv_stream_data do |conn, flags, stream_id, offset, data, user_data|
#     # Handle received stream data
#     fin = (flags & 0x01) != 0
#     puts "Received #{data.size} bytes on stream #{stream_id} (fin=#{fin})"
#   end
#   .on_handshake_completed do |conn|
#     puts "QUIC handshake completed!"
#   end
#
# # Create QUIC connection
# connection = Ngtcp2::Connection.client_new(
#   dcid: dcid,
#   scid: scid,
#   path: path.path,
#   version: Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1,
#   callbacks: callbacks,
#   settings: settings,
#   transport_params: params
# )
#
# # Setup TLS/crypto context
# ssl_ctx = OpenSSL::SSL::Context::Client.new
# ssl_ctx.alpn_protocols = ["h3"] # HTTP/3 over QUIC
# crypto_ctx = Ngtcp2::CryptoContext.client(ssl_ctx, hostname: "example.com")
# crypto_ctx.connection_handle = connection.to_unsafe.as(Pointer(Void))
# connection.tls_native_handle = crypto_ctx.to_unsafe
#
# # Open a bidirectional stream
# stream = connection.open_bidi_stream
#
# # Send data on the stream
# data = Ngtcp2::Vec.from_slices(["GET / HTTP/1.1\r\n\r\n".to_slice])
# written, data_written = stream.write(
#   path: path,
#   buffer: packet_buffer,
#   data: data,
#   flags: 0_u32,
#   timestamp: (Time.instant - reference).total_nanoseconds.to_u64
# )
#
# # Clean up when done
# stream.shutdown
# connection.destroy
# ```
#
# ### Server Example
#
# ```
# require "ngtcp2"
# require "openssl"
#
# # Validate incoming Initial packet before creating connection
# packet = receive_udp_packet()
# unless Ngtcp2.accept?(packet)
#   # Invalid packet, ignore or send version negotiation
#   next
# end
#
# # Create connection IDs
# dcid = Ngtcp2::ConnectionID.random
# scid = Ngtcp2::ConnectionID.random
#
# # Setup network path
# path = Ngtcp2::PathStorage.new
# path.local.from_sockaddr(local_addr)
# path.remote.from_sockaddr(remote_addr)
#
# # Configure settings and parameters (similar to client)
# settings = Ngtcp2::Settings.new
# params = Ngtcp2::TransportParams.new
#
# # Setup callbacks
# callbacks = Ngtcp2::Callbacks.new(:server)
#   .on_recv_stream_data { |conn, flags, stream_id, offset, data, user_data|
#   # Handle stream data
#   }
#
# # Create server connection
# connection = Ngtcp2::Connection.server_new(
#   dcid: dcid,
#   scid: scid,
#   path: path.path,
#   version: Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1,
#   callbacks: callbacks,
#   settings: settings,
#   transport_params: params
# )
#
# # Setup TLS/crypto context
# ssl_ctx = OpenSSL::SSL::Context::Server.new
# ssl_ctx.certificate_chain = "cert.pem"
# ssl_ctx.private_key = "key.pem"
# ssl_ctx.alpn_protocols = ["h3"]
# crypto_ctx = Ngtcp2::CryptoContext.server(ssl_ctx)
# crypto_ctx.connection_handle = connection.to_unsafe.as(Pointer(Void))
# connection.tls_native_handle = crypto_ctx.to_unsafe
# ```
#
# ## Error Handling
#
# The library provides typed exceptions for different error categories.
# See `Ngtcp2::Error` for detailed error handling documentation.
#
# ```
# begin
#   connection.read_packet(path, packet_data, timestamp)
# rescue ex : Ngtcp2::CryptoError
#   puts "Crypto error: #{ex.message}"
# rescue ex : Ngtcp2::FlowControlError
#   puts "Flow control error: #{ex.message}"
# rescue ex : Ngtcp2::StreamError
#   puts "Stream error: #{ex.message}"
# rescue ex : Ngtcp2::ProtocolError
#   puts "Protocol violation: #{ex.message}"
# rescue ex : Ngtcp2::Error
#   puts "General error: #{ex.message} (fatal: #{ex.fatal?})"
# end
# ```
#
# ## Logging
#
# The library uses Crystal's `Log` module for structured logging:
#
# ```
# Log.setup do |c|
#   c.bind "ngtcp2.*", :debug, Log::IOBackend.new
#   c.bind "ngtcp2.connection", :info, Log::IOBackend.new
#   c.bind "ngtcp2.stream", :debug, Log::IOBackend.new
# end
# ```
#
# ## Resources
#
# - [QUIC RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) - QUIC Protocol Specification
# - [ngtcp2 Documentation](https://nghttp2.org/ngtcp2/) - Upstream C library documentation
# - [QUIC Working Group](https://quicwg.org/) - IETF QUIC standardization
module Ngtcp2
  # Current version of the `ngtcp2` Crystal shard.
  VERSION = "1.0.0"

  @@ossl_initialized = false

  # :nodoc:
  # Initializes the OpenSSL QUIC crypto backend once per process.
  #
  # Calling this method multiple times is safe; subsequent calls are no-ops.
  # Raises `Ngtcp2::Error` if backend initialization fails.
  #
  # ```
  # Ngtcp2.init_crypto_ossl
  # ```
  def self.init_crypto_ossl : Nil
    return if @@ossl_initialized
    result = LibCryptoOssl.ngtcp2_crypto_ossl_init
    check_error(result, "Failed to initialize ngtcp2_crypto_ossl") if result != 0
    @@ossl_initialized = true
  end

  # Check if a stream ID represents a bidirectional stream
  #
  # ```
  # if Ngtcp2.bidi_stream?(stream_id)
  #   puts "Bidirectional stream"
  # end
  # ```
  def self.bidi_stream?(stream_id : Int64) : Bool
    LibNgtcp2.ngtcp2_is_bidi_stream(stream_id) != 0
  end

  # Validate an incoming Initial packet (server-side)
  #
  # This is used by servers to quickly check if a packet is a valid Initial
  # packet before creating a connection.
  #
  # Returns true if the packet is acceptable, false otherwise.
  #
  # ```
  # packet = receive_udp_packet()
  # if Ngtcp2.accept?(packet)
  #   # Create connection and process packet
  # end
  # ```
  def self.accept?(packet : Bytes) : Bool
    hd = LibNgtcp2::PktHd.new
    result = LibNgtcp2.ngtcp2_accept(pointerof(hd), packet.to_unsafe, LibC::SizeT.new(packet.size))
    result == 0
  end

  # Check if a QUIC version is supported by the library
  #
  # This is useful for servers to check if they support a version
  # requested by a client before attempting to create a connection.
  #
  # ```
  # if Ngtcp2.supported_version?(client_version)
  #   puts "Version #{client_version} is supported"
  # else
  #   # Send version negotiation packet
  # end
  # ```
  def self.supported_version?(version : UInt32) : Bool
    LibNgtcp2.ngtcp2_is_supported_version(version) != 0
  end

  # Check if a version is a reserved version number
  #
  # Reserved versions are used for version negotiation and greasing
  # to prevent ossification of the protocol. They follow the pattern
  # 0x?a?a?a?a where ? is any hex digit.
  #
  # Returns true if the version is reserved, false otherwise.
  #
  # ```
  # if Ngtcp2.reserved_version?(version)
  #   # This is a grease version, ignore it
  # end
  # ```
  def self.reserved_version?(version : UInt32) : Bool
    LibNgtcp2.ngtcp2_is_reserved_version(version) != 0
  end

  # Select the best version from preferred and offered lists
  #
  # This performs version negotiation by finding the first version
  # from the preferred list that also appears in the offered list.
  #
  # Returns the selected version, or 0 if no common version is found.
  #
  # ```
  # preferred = [LibNgtcp2::NGTCP2_PROTO_VER_V1, LibNgtcp2::NGTCP2_PROTO_VER_V2]
  # offered = [0x0a0a0a0a_u32, LibNgtcp2::NGTCP2_PROTO_VER_V1]
  #
  # if version = Ngtcp2.select_version(preferred, offered)
  #   puts "Selected version: #{version.to_s(16)}"
  # else
  #   puts "No compatible version found"
  # end
  # ```
  def self.select_version(
    preferred_versions : Array(UInt32),
    offered_versions : Array(UInt32),
  ) : UInt32
    LibNgtcp2.ngtcp2_select_version(
      preferred_versions.to_unsafe,
      LibC::SizeT.new(preferred_versions.size),
      offered_versions.to_unsafe,
      LibC::SizeT.new(offered_versions.size)
    )
  end

  # Infer the QUIC transport error code from a ngtcp2 library error
  #
  # This converts internal ngtcp2 error codes to the corresponding
  # QUIC transport error codes for the wire protocol.
  #
  # Returns the QUIC transport error code, or 0 if the error doesn't
  # map to a transport error.
  #
  # ```
  # begin
  #   # Some ngtcp2 operation that fails
  # rescue ex : Ngtcp2::Error
  #   transport_error = Ngtcp2.infer_quic_transport_error_code(ex.error_code)
  #   # Send connection close with transport_error
  # end
  # ```
  def self.infer_quic_transport_error_code(liberr : Int32) : UInt64
    LibNgtcp2.ngtcp2_err_infer_quic_transport_error_code(liberr)
  end

  # Get ngtcp2 library version information
  #
  # Returns library version info including age, version number, and version string.
  #
  # ```
  # info = Ngtcp2.version_info
  # puts "ngtcp2 version: #{info.version_string}"
  # puts "version number: #{info.version_num}"
  # ```
  def self.version_info : LibNgtcp2::Info
    LibNgtcp2.ngtcp2_version(0).value
  end

  # Get ngtcp2 library version string
  #
  # Returns the version string (e.g., "1.0.0").
  #
  # ```
  # puts "Using ngtcp2 version #{Ngtcp2.version_string}"
  # ```
  def self.version_string : String
    String.new(version_info.version_str)
  end

  # Get ngtcp2 library version number
  #
  # Returns the version as an integer.
  #
  # ```
  # if Ngtcp2.version_number >= 10000
  #   # Use features from version 1.0.0+
  # end
  # ```
  def self.version_number : Int32
    version_info.version_num
  end

  # Convert library error code to human-readable string
  #
  # ```
  # error_msg = Ngtcp2.strerror(-201) # => "invalid argument"
  # ```
  def self.strerror(liberr : Int32) : String
    String.new(LibNgtcp2.ngtcp2_strerror(liberr))
  end

  # Check if a library error is fatal
  #
  # Fatal errors indicate the connection must be closed immediately.
  #
  # ```
  # if Ngtcp2.fatal_error?(error_code)
  #   connection.close
  # end
  # ```
  def self.fatal_error?(liberr : Int32) : Bool
    LibNgtcp2.ngtcp2_err_is_fatal(liberr) != 0
  end
end

require "./ngtcp2/bindings/lib_ngtcp2"
require "./ngtcp2/bindings/lib_ssl_ext"
require "./ngtcp2/bindings/lib_crypto_ossl"
require "./ngtcp2/crypto/crypto_token"
require "./ngtcp2/crypto/crypto_utils"
require "./ngtcp2/memory"
require "./ngtcp2/error"
require "./ngtcp2/connection_id"
require "./ngtcp2/addr"
require "./ngtcp2/path_storage"
require "./ngtcp2/settings"
require "./ngtcp2/preferred_address"
require "./ngtcp2/version_info"
require "./ngtcp2/transport_params"
require "./ngtcp2/vec"
require "./ngtcp2/callbacks"
require "./ngtcp2/packet_info"
require "./ngtcp2/connection_info"
require "./ngtcp2/connection_close_error"
require "./ngtcp2/stream"
require "./ngtcp2/connection"
require "./ngtcp2/crypto/crypto_conn_ref"

# Load OpenSSL crypto context
require "./ngtcp2/crypto/ssl_session"
require "./ngtcp2/session"
require "./ngtcp2/crypto/crypto_context"
require "./ngtcp2/crypto/ssl"

require "./ngtcp2/packet"
