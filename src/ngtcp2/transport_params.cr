module Ngtcp2
  # QUIC transport parameters (RFC 9000 section 18.2): what an endpoint tells
  # its peer about its limits. Used for the local ones when creating a
  # `Connection`, and returned by `Connection#remote_transport_params`.
  #
  # The defaults of all stream and data limits are zero, as in the RFC, so a
  # peer cannot send anything until they are set.
  #
  # ```
  # params = Ngtcp2::TransportParams.new
  # params.initial_max_data = 1_048_576
  # params.initial_max_stream_data_bidi_remote = 262_144
  # params.initial_max_streams_bidi = 100
  # params.max_idle_timeout = 30.seconds
  # ```
  #
  # Connection IDs and version information are filled in by the connection. A
  # `TransportParams` can be shared by any number of connections: they copy it.
  class TransportParams
    # The most connection IDs ngtcp2 can store for a peer.
    MAX_ACTIVE_CONNECTION_ID_LIMIT = 8

    @native : LibNgtcp2::TransportParams

    def initialize
      @native = uninitialized LibNgtcp2::TransportParams
      LibNgtcp2.transport_params_default(LibNgtcp2::TRANSPORT_PARAMS_VERSION, pointerof(@native))
    end

    # :nodoc:
    def initialize(@native : LibNgtcp2::TransportParams)
      # Points into memory of the connection.
      @native.version_info = LibNgtcp2::VersionInfo.new
      @native.version_info_present = 0
    end

    private macro limit(name, doc)
      # {{ doc.id }}
      def {{ name.id }} : UInt64
        @native.{{ name.id }}
      end

      def {{ name.id }}=(value : Int)
        @native.{{ name.id }} = Ngtcp2.varint(value, {{ name.id.stringify }})
        value
      end
    end

    limit initial_max_data, "How many bytes the peer may send on all streams together."
    limit initial_max_stream_data_bidi_local, "How many bytes the peer may send on a bidirectional stream opened by the endpoint that sent these parameters."
    limit initial_max_stream_data_bidi_remote, "How many bytes the peer may send on a bidirectional stream it opened."
    limit initial_max_stream_data_uni, "How many bytes the peer may send on a unidirectional stream."

    private macro stream_limit(name, doc)
      # {{ doc.id }}
      def {{ name.id }} : UInt64
        @native.{{ name.id }}
      end

      def {{ name.id }}=(value : Int)
        raise ArgumentError.new("{{ name.id }} out of range: #{value}") unless 0 <= value <= 1_i64 << 60
        @native.{{ name.id }} = value.to_u64
        value
      end
    end

    stream_limit initial_max_streams_bidi, "How many bidirectional streams the peer may open."
    stream_limit initial_max_streams_uni, "How many unidirectional streams the peer may open."

    # How long the connection may be idle before it is dropped. Nil means
    # forever. The smaller value of the two endpoints counts.
    def max_idle_timeout : Time::Span?
      Ngtcp2.span(@native.max_idle_timeout) unless @native.max_idle_timeout == 0
    end

    def max_idle_timeout=(value : Time::Span?)
      @native.max_idle_timeout = value ? Ngtcp2.nanoseconds(value) : 0_u64
      value
    end

    # The largest UDP payload this endpoint is willing to receive.
    def max_udp_payload_size : UInt64
      @native.max_udp_payload_size
    end

    def max_udp_payload_size=(value : Int)
      unless MIN_UDP_PAYLOAD_SIZE <= value <= MAX_UDP_PAYLOAD_SIZE
        raise ArgumentError.new("max_udp_payload_size out of range: #{value}")
      end
      @native.max_udp_payload_size = value.to_u64
      value
    end

    # How many connection IDs this endpoint stores for its peer, 2 to 8.
    def active_connection_id_limit : UInt64
      @native.active_connection_id_limit
    end

    def active_connection_id_limit=(value : Int)
      unless 2 <= value <= MAX_ACTIVE_CONNECTION_ID_LIMIT
        raise ArgumentError.new("active_connection_id_limit out of range: #{value}")
      end
      @native.active_connection_id_limit = value.to_u64
      value
    end

    # The power of two by which ACK delays are scaled, at most 20.
    def ack_delay_exponent : UInt64
      @native.ack_delay_exponent
    end

    def ack_delay_exponent=(value : Int)
      raise ArgumentError.new("ack_delay_exponent out of range: #{value}") unless 0 <= value <= 20
      @native.ack_delay_exponent = value.to_u64
      value
    end

    # The longest this endpoint delays an ACK; less than 2^14 milliseconds.
    def max_ack_delay : Time::Span
      Ngtcp2.span(@native.max_ack_delay)
    end

    def max_ack_delay=(value : Time::Span)
      unless Time::Span.zero <= value < (1 << 14).milliseconds
        raise ArgumentError.new("max_ack_delay out of range: #{value}")
      end
      @native.max_ack_delay = Ngtcp2.nanoseconds(value)
      value
    end

    # The largest DATAGRAM frame (RFC 9221) this endpoint accepts, including its
    # header. Zero, the default, means datagrams are not supported.
    def max_datagram_frame_size : UInt64
      @native.max_datagram_frame_size
    end

    def max_datagram_frame_size=(value : Int)
      @native.max_datagram_frame_size = Ngtcp2.varint(value, "max_datagram_frame_size")
      value
    end

    # Asks the peer not to migrate to another address, except to the
    # `#preferred_address`.
    def disable_active_migration? : Bool
      @native.disable_active_migration != 0
    end

    def disable_active_migration=(value : Bool)
      @native.disable_active_migration = value ? 1_u8 : 0_u8
      value
    end

    # Allows the peer to send packets with a cleared fixed bit (RFC 9287).
    def grease_quic_bit? : Bool
      @native.grease_quic_bit != 0
    end

    def grease_quic_bit=(value : Bool)
      @native.grease_quic_bit = value ? 1_u8 : 0_u8
      value
    end

    # Allows the peer to reset streams with partial delivery: with RESET_STREAM_AT, which says
    # how much of the stream arrives nevertheless. `Callbacks#on_stream_reset` is called after
    # that much was received. False by default.
    #
    # If the peer has set it, `Connection#shutdown_stream_write` can do the same.
    def reset_stream_at? : Bool
      Ngtcp2.reset_stream_at? && @native.reset_stream_at != 0
    end

    # Raises `IncompatibleLibraryError` unless `Ngtcp2.reset_stream_at?`.
    def reset_stream_at=(value : Bool)
      if value && !Ngtcp2.reset_stream_at?
        raise IncompatibleLibraryError.new("This build of ngtcp2 has no RESET_STREAM_AT; run scripts/build-ngtcp2.sh with NGTCP2_BUNDLED=1")
      end
      @native.reset_stream_at = value ? 1_u8 : 0_u8
      value
    end

    # An address the client should migrate to. Only servers can set it.
    def preferred_address : PreferredAddress?
      PreferredAddress.from(pointerof(@native.@preferred_addr)) unless @native.preferred_addr_present == 0
    end

    def preferred_address=(value : PreferredAddress?)
      if value
        @native.preferred_addr = value.to_native
        @native.preferred_addr_present = 1
      else
        @native.preferred_addr = LibNgtcp2::PreferredAddr.new
        @native.preferred_addr_present = 0
      end
      value
    end

    # The token that lets clients recognize a stateless reset of the connection
    # ID chosen during the handshake. Only servers can set it;
    # `Connection.server` derives it when given a `TokenSecret`.
    def stateless_reset_token : StatelessResetToken?
      StatelessResetToken.new(@native.stateless_reset_token) unless @native.stateless_reset_token_present == 0
    end

    def stateless_reset_token=(value : StatelessResetToken?)
      @native.stateless_reset_token = value ? value.to_static_array : StaticArray(UInt8, 16).new(0_u8)
      @native.stateless_reset_token_present = value ? 1_u8 : 0_u8
      value
    end

    # The destination connection ID of the client's first Initial packet, as
    # sent by a server.
    def original_destination_connection_id : ConnectionID?
      ConnectionID.new(@native.original_dcid) unless @native.original_dcid_present == 0
    end

    # The source connection ID the endpoint used during the handshake.
    def initial_source_connection_id : ConnectionID?
      ConnectionID.new(@native.initial_scid) unless @native.initial_scid_present == 0
    end

    # The source connection ID of the Retry packet, as sent by a server.
    def retry_source_connection_id : ConnectionID?
      ConnectionID.new(@native.retry_scid) unless @native.retry_scid_present == 0
    end

    # :nodoc:
    #
    # A copy for creating a connection. ngtcp2 aborts the process if
    # `initial_scid` is present, which it is when these came from a connection.
    def to_native : LibNgtcp2::TransportParams
      native = @native
      native.original_dcid_present = 0
      native.initial_scid_present = 0
      native.retry_scid_present = 0
      native
    end

    # :nodoc:
    #
    # The parameters that a client remembers for 0-RTT (RFC 9000 section 7.4.1).
    # A server must not accept early data from a session created under others.
    def write_early_data_context(io : IO) : Nil
      {initial_max_data, initial_max_stream_data_bidi_local, initial_max_stream_data_bidi_remote,
       initial_max_stream_data_uni, initial_max_streams_bidi, initial_max_streams_uni,
       active_connection_id_limit, max_datagram_frame_size, @native.disable_active_migration.to_u64,
       reset_stream_at? ? 1_u64 : 0_u64}.each do |value|
        io.write_bytes(value, IO::ByteFormat::BigEndian)
      end
    end
  end
end
