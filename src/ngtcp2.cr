{% if compare_versions(Crystal::VERSION, "1.22.1") < 0 %}
  {% raise "ngtcp2 requires Crystal 1.22.1 or later, because of bugs in mutexes and timeouts of earlier ones" %}
{% end %}

require "./ngtcp2/bindings/*"
require "./ngtcp2/runtime"
require "./ngtcp2/time"
require "./ngtcp2/errors"
require "./ngtcp2/connection_id"
require "./ngtcp2/stateless_reset_token"
require "./ngtcp2/path"
require "./ngtcp2/preferred_address"
require "./ngtcp2/settings"
require "./ngtcp2/transport_params"
require "./ngtcp2/packet_header"
require "./ngtcp2/version_cid"
require "./ngtcp2/packet"
require "./ngtcp2/token_secret"
require "./ngtcp2/certificate"
require "./ngtcp2/session_ticket"
require "./ngtcp2/tls/*"
require "./ngtcp2/close_info"
require "./ngtcp2/stats"
require "./ngtcp2/write_result"
require "./ngtcp2/callbacks"
require "./ngtcp2/connection"

# QUIC version 1 and 2 (RFC 9000, RFC 9001, RFC 9369) on top of
# [ngtcp2](https://github.com/ngtcp2/ngtcp2) and its OpenSSL backend.
#
# ngtcp2 does no I/O. A `Connection` consumes received UDP payloads
# (`Connection#read_packet`), produces UDP payloads to send
# (`Connection#write_packet`, `Connection#write_stream`) and says when it next
# needs attention (`Connection#expiry`); sockets and timers are the caller's.
#
# * `ClientTLS` and `ServerTLS` hold certificates, ALPN and verification.
# * `Packet` handles the packets a server sees before a connection exists.
# * `TokenSecret` makes Retry, address validation and stateless reset tokens.
module Ngtcp2
  VERSION = {{ read_file("#{__DIR__}/../shard.yml").lines.find(&.starts_with?("version:")).split(":")[1].strip }}

  # QUIC version 1 (RFC 9000).
  QUIC_V1 = LibNgtcp2::PROTO_VER_V1
  # QUIC version 2 (RFC 9369).
  QUIC_V2 = LibNgtcp2::PROTO_VER_V2

  # The smallest UDP payload every QUIC path must carry, and so the smallest
  # buffer that can be passed to the packet writing methods.
  MIN_UDP_PAYLOAD_SIZE = LibNgtcp2::MAX_UDP_PAYLOAD_SIZE

  # The largest UDP payload ngtcp2 ever writes.
  MAX_UDP_PAYLOAD_SIZE = LibNgtcp2::MAX_TX_UDP_PAYLOAD_SIZE

  # The largest value a QUIC variable-length integer can hold.
  MAX_VARINT = (1_u64 << 62) - 1

  # Whether this build of ngtcp2 speaks *version*.
  def self.supported_version?(version : UInt32) : Bool
    LibNgtcp2.is_supported_version(version) != 0
  end

  # Whether *version* is reserved for exercising version negotiation.
  def self.reserved_version?(version : UInt32) : Bool
    LibNgtcp2.is_reserved_version(version) != 0
  end

  # Whether this build of ngtcp2 can reset streams with partial delivery, which is a
  # [draft](https://datatracker.ietf.org/doc/html/draft-ietf-quic-reliable-stream-reset-11).
  # See `TransportParams#reset_stream_at=` and `Connection#shutdown_stream_write`.
  #
  # The copy that `scripts/build-ngtcp2.sh` builds can, those of the system cannot so far.
  def self.reset_stream_at? : Bool
    Link::RESET_STREAM_AT
  end

  # Whether *stream_id* names a bidirectional stream.
  def self.bidi_stream?(stream_id : Int64) : Bool
    stream_id & 0x2 == 0
  end

  # The version of the ngtcp2 library in use, for example `"1.27.0"`.
  def self.library_version : String
    String.new(LibNgtcp2.version(0).value.version_str)
  end
end
