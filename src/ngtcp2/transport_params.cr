require "./preferred_address"
require "./version_info"

module Ngtcp2
  # Crystal wrapper for ngtcp2_transport_params with builder pattern
  #
  # This wrapper provides a Crystal-friendly interface to QUIC transport parameters
  # with sensible defaults and a builder pattern for configuration.
  class TransportParams
    @params : LibNgtcp2::TransportParams

    # Create a new TransportParams with ngtcp2 defaults
    def initialize
      @params = LibNgtcp2::TransportParams.new
      LibNgtcp2.ngtcp2_transport_params_default_versioned(LibNgtcp2::NGTCP2_TRANSPORT_PARAMS_VERSION, pointerof(@params))
    end

    # Set the maximum idle timeout
    #
    # ```
    # params.max_idle_timeout(30.seconds)
    # ```
    def max_idle_timeout(duration : Time::Span) : self
      @params.max_idle_timeout = duration.total_nanoseconds.to_u64
      self
    end

    # Get the maximum idle timeout
    def max_idle_timeout : Time::Span
      Time::Span.new(nanoseconds: @params.max_idle_timeout.to_i64)
    end

    # Set the maximum number of bidirectional streams
    #
    # ```
    # params.max_streams_bidi(100)
    # ```
    def max_streams_bidi(count : UInt64) : self
      @params.initial_max_streams_bidi = count
      self
    end

    # Get the maximum bidirectional streams
    def max_streams_bidi : UInt64
      @params.initial_max_streams_bidi
    end

    # Set the maximum number of unidirectional streams
    #
    # ```
    # params.max_streams_uni(100)
    # ```
    def max_streams_uni(count : UInt64) : self
      @params.initial_max_streams_uni = count
      self
    end

    # Get the maximum unidirectional streams
    def max_streams_uni : UInt64
      @params.initial_max_streams_uni
    end

    # Set the maximum stream data for bidirectional streams (local)
    #
    # ```
    # params.max_stream_data_bidi_local(1_048_576) # 1MB
    # ```
    def max_stream_data_bidi_local(size : UInt64) : self
      @params.initial_max_stream_data_bidi_local = size
      self
    end

    # Get the maximum stream data for bidirectional streams (local)
    def max_stream_data_bidi_local : UInt64
      @params.initial_max_stream_data_bidi_local
    end

    # Set the maximum stream data for bidirectional streams (remote)
    #
    # ```
    # params.max_stream_data_bidi_remote(1_048_576) # 1MB
    # ```
    def max_stream_data_bidi_remote(size : UInt64) : self
      @params.initial_max_stream_data_bidi_remote = size
      self
    end

    # Get the maximum stream data for bidirectional streams (remote)
    def max_stream_data_bidi_remote : UInt64
      @params.initial_max_stream_data_bidi_remote
    end

    # Set the maximum stream data for unidirectional streams
    #
    # ```
    # params.max_stream_data_uni(1_048_576) # 1MB
    # ```
    def max_stream_data_uni(size : UInt64) : self
      @params.initial_max_stream_data_uni = size
      self
    end

    # Get the maximum stream data for unidirectional streams
    def max_stream_data_uni : UInt64
      @params.initial_max_stream_data_uni
    end

    # Set the connection-wide maximum data
    #
    # ```
    # params.max_data(10_485_760) # 10MB
    # ```
    def max_data(size : UInt64) : self
      @params.initial_max_data = size
      self
    end

    # Get the connection-wide maximum data
    def max_data : UInt64
      @params.initial_max_data
    end

    # Set the maximum datagram frame size
    #
    # ```
    # params.max_datagram_frame_size(1200)
    # ```
    def max_datagram_frame_size(size : UInt64) : self
      @params.max_datagram_frame_size = size
      self
    end

    # Get the maximum datagram frame size
    def max_datagram_frame_size : UInt64
      @params.max_datagram_frame_size
    end

    # Set the original destination connection ID (for servers)
    #
    # ```
    # params.original_dcid(connection_id)
    # ```
    def original_dcid(cid : ConnectionID) : self
      @params.original_dcid_present = 1_u8
      cid_bytes = cid.to_bytes
      @params.original_dcid.datalen = cid_bytes.size.to_u64
      cid_bytes.each_with_index { |byte, index| @params.original_dcid.data[index] = byte }
      self
    end

    # Clear the original destination connection ID
    def clear_original_dcid : self
      @params.original_dcid_present = 0_u8
      self
    end

    # Check if original DCID is present
    def original_dcid_present? : Bool
      @params.original_dcid_present != 0
    end

    # Set whether to grease the QUIC bit
    #
    # ```
    # params.grease_quic_bit(false)
    # ```
    def grease_quic_bit(enabled : Bool) : self
      @params.grease_quic_bit = enabled ? 1_u8 : 0_u8
      self
    end

    # Check if QUIC bit greasing is enabled
    def grease_quic_bit? : Bool
      @params.grease_quic_bit != 0
    end

    # Set the maximum UDP payload size
    #
    # ```
    # params.max_udp_payload_size(1500)
    # ```
    def max_udp_payload_size(size : UInt64) : self
      @params.max_udp_payload_size = size
      self
    end

    # Get the maximum UDP payload size
    def max_udp_payload_size : UInt64
      @params.max_udp_payload_size
    end

    # Set the active connection ID limit
    #
    # ```
    # params.active_connection_id_limit(8)
    # ```
    def active_connection_id_limit(limit : UInt64) : self
      @params.active_connection_id_limit = limit
      self
    end

    # Get the active connection ID limit
    def active_connection_id_limit : UInt64
      @params.active_connection_id_limit
    end

    # Set the ACK delay exponent
    #
    # ```
    # params.ack_delay_exponent(3)
    # ```
    def ack_delay_exponent(exponent : UInt64) : self
      @params.ack_delay_exponent = exponent
      self
    end

    # Get the ACK delay exponent
    def ack_delay_exponent : UInt64
      @params.ack_delay_exponent
    end

    # Set the maximum ACK delay
    #
    # ```
    # params.max_ack_delay(25.milliseconds)
    # ```
    def max_ack_delay(duration : Time::Span) : self
      @params.max_ack_delay = duration.total_milliseconds.to_u64
      self
    end

    # Get the maximum ACK delay
    def max_ack_delay : Time::Span
      Time::Span.new(milliseconds: @params.max_ack_delay.to_i64)
    end

    # Set whether to disable active migration
    #
    # ```
    # params.disable_active_migration(true)
    # ```
    def disable_active_migration(disable : Bool) : self
      @params.disable_active_migration = disable ? 1_u8 : 0_u8
      self
    end

    # Check if active migration is disabled
    def disable_active_migration? : Bool
      @params.disable_active_migration != 0
    end

    # Set the initial source connection ID
    #
    # ```
    # params.initial_scid(connection_id)
    # ```
    def initial_scid(cid : ConnectionID) : self
      @params.initial_scid_present = 1_u8
      cid_bytes = cid.to_bytes
      @params.initial_scid.datalen = cid_bytes.size.to_u64
      cid_bytes.each_with_index { |byte, index| @params.initial_scid.data[index] = byte }
      self
    end

    # Clear the initial source connection ID
    def clear_initial_scid : self
      @params.initial_scid_present = 0_u8
      self
    end

    # Check if initial SCID is present
    def initial_scid_present? : Bool
      @params.initial_scid_present != 0
    end

    # Set the retry source connection ID
    #
    # ```
    # params.retry_scid(connection_id)
    # ```
    def retry_scid(cid : ConnectionID) : self
      @params.retry_scid_present = 1_u8
      cid_bytes = cid.to_bytes
      @params.retry_scid.datalen = cid_bytes.size.to_u64
      cid_bytes.each_with_index { |byte, index| @params.retry_scid.data[index] = byte }
      self
    end

    # Clear the retry source connection ID
    def clear_retry_scid : self
      @params.retry_scid_present = 0_u8
      self
    end

    # Check if retry SCID is present
    def retry_scid_present? : Bool
      @params.retry_scid_present != 0
    end

    # Set the stateless reset token
    #
    # ```
    # params.stateless_reset_token(token_bytes)
    # ```
    def stateless_reset_token(token : Bytes) : self
      raise ArgumentError.new("Token must be 16 bytes") unless token.size == 16
      @params.stateless_reset_token_present = 1_u8
      16.times { |i| @params.stateless_reset_token[i] = token[i] }
      self
    end

    # Clear the stateless reset token
    def clear_stateless_reset_token : self
      @params.stateless_reset_token_present = 0_u8
      self
    end

    # Check if stateless reset token is present
    def stateless_reset_token_present? : Bool
      @params.stateless_reset_token_present != 0
    end

    # Set the preferred address
    #
    # Sets the server's preferred address for NAT rebinding support.
    #
    # ```
    # ipv4_addr = Socket::IPAddress.new("192.0.2.1", 4433)
    # ipv6_addr = Socket::IPAddress.new("2001:db8::1", 4433)
    # cid = ConnectionID.random(8)
    # token = Random::Secure.random_bytes(16)
    #
    # pref_addr = PreferredAddress.new(
    #   cid: cid,
    #   ipv4: ipv4_addr,
    #   ipv6: ipv6_addr,
    #   stateless_reset_token: token
    # )
    # params.preferred_addr(pref_addr)
    # ```
    def preferred_addr(addr : PreferredAddress) : self
      @params.preferred_addr = addr.to_lib
      @params.preferred_addr_present = 1_u8
      self
    end

    # Clear the preferred address
    def clear_preferred_addr : self
      @params.preferred_addr_present = 0_u8
      self
    end

    # Check if preferred address is present
    def preferred_addr_present? : Bool
      @params.preferred_addr_present != 0
    end

    # Set version information
    #
    # Sets version negotiation information for this connection.
    #
    # ```
    # ver_info = VersionInfo.new(
    #   chosen_version: LibNgtcp2::NGTCP2_PROTO_VER_V1,
    #   available_versions: [
    #     LibNgtcp2::NGTCP2_PROTO_VER_V1,
    #     LibNgtcp2::NGTCP2_PROTO_VER_V2,
    #   ]
    # )
    # params.version_info(ver_info)
    # ```
    def version_info(info : VersionInfo) : self
      @params.version_info = info.to_lib
      @params.version_info_present = 1_u8
      self
    end

    # Clear version information
    def clear_version_info : self
      @params.version_info_present = 0_u8
      self
    end

    # Check if version information is present
    def version_info_present? : Bool
      @params.version_info_present != 0
    end

    # Returns pointer for FFI integration
    #
    # This allows TransportParams to be passed directly to ngtcp2 functions.
    def to_unsafe : Pointer(LibNgtcp2::TransportParams)
      pointerof(@params)
    end

    # Encode transport parameters to wire format
    #
    # Returns the encoded transport parameters as Bytes, or nil on error.
    #
    # ```
    # params = TransportParams.new.max_idle_timeout(30.seconds)
    # if encoded = params.encode
    #   # Send encoded params over the wire
    # end
    # ```
    def encode : Bytes?
      buffer = Bytes.new(512) # Max typical transport params size
      written = LibNgtcp2.ngtcp2_transport_params_encode_versioned(
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        LibNgtcp2::NGTCP2_TRANSPORT_PARAMS_VERSION,
        pointerof(@params)
      )
      return nil if written < 0
      buffer[0, written]
    end

    # Decode transport parameters from wire format
    #
    # Returns a new TransportParams instance, or nil on error.
    #
    # ```
    # if params = TransportParams.decode(wire_data)
    #   puts "Max idle timeout: #{params.max_idle_timeout}"
    # end
    # ```
    def self.decode(data : Bytes) : TransportParams?
      params = TransportParams.new
      result = LibNgtcp2.ngtcp2_transport_params_decode_versioned(
        LibNgtcp2::NGTCP2_TRANSPORT_PARAMS_VERSION,
        params.to_unsafe,
        data.to_unsafe,
        LibC::SizeT.new(data.size)
      )
      return nil if result != 0
      params
    end
  end
end
