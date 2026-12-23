module Ngtcp2
  # Crystal wrapper for ngtcp2_settings with builder pattern
  #
  # This wrapper provides a Crystal-friendly interface to ngtcp2 settings
  # with sensible defaults and a builder pattern for configuration.
  class Settings
    DEFAULT_PACKET_BUFFER = 1452

    @settings : LibNgtcp2::Settings

    # Create a new Settings with ngtcp2 defaults
    def initialize
      @settings = LibNgtcp2::Settings.new
      LibNgtcp2.ngtcp2_settings_default_versioned(LibNgtcp2::NGTCP2_SETTINGS_VERSION, pointerof(@settings))
    end

    # Set the congestion control algorithm
    #
    # ```
    # settings.congestion_control(LibNgtcp2::CCAlgo::CUBIC)
    # ```
    def congestion_control(algo : LibNgtcp2::CCAlgo) : self
      @settings.cc_algo = algo
      self
    end

    # Get the congestion control algorithm
    def congestion_control : LibNgtcp2::CCAlgo
      @settings.cc_algo
    end

    # Set the maximum UDP payload size for transmission
    #
    # ```
    # settings.max_tx_udp_payload_size(1200)
    # ```
    def max_tx_udp_payload_size(size : Int32) : self
      @settings.max_tx_udp_payload_size = LibC::SizeT.new(size)
      self
    end

    # Get the maximum UDP payload size for transmission
    def max_tx_udp_payload_size : Int32
      max = @settings.max_tx_udp_payload_size
      max > 0 ? max.to_i : DEFAULT_PACKET_BUFFER
    end

    # Set the initial timestamp (for testing)
    #
    # ```
    # reference = Time.instant
    # ts = (Time.instant - reference).total_nanoseconds.to_u64
    # settings.initial_timestamp(ts)
    # ```
    def initial_timestamp(ts : UInt64) : self
      @settings.initial_ts = ts
      self
    end

    # Get the initial timestamp
    def initial_timestamp : UInt64
      @settings.initial_ts
    end

    # Set the initial RTT estimate
    #
    # ```
    # settings.initial_rtt(25.milliseconds)
    # ```
    def initial_rtt(duration : Time::Span) : self
      @settings.initial_rtt = duration.total_nanoseconds.to_u64
      self
    end

    # Get the initial RTT
    def initial_rtt : Time::Span
      Time::Span.new(nanoseconds: @settings.initial_rtt.to_i64)
    end

    # Set the maximum connection window size
    #
    # ```
    # settings.max_window(10_000_000)
    # ```
    def max_window(size : UInt64) : self
      @settings.max_window = size
      self
    end

    # Get the maximum connection window
    def max_window : UInt64
      @settings.max_window
    end

    # Set the maximum stream window size
    #
    # ```
    # settings.max_stream_window(5_000_000)
    # ```
    def max_stream_window(size : UInt64) : self
      @settings.max_stream_window = size
      self
    end

    # Get the maximum stream window
    def max_stream_window : UInt64
      @settings.max_stream_window
    end

    # Set the handshake timeout
    #
    # ```
    # settings.handshake_timeout(10.seconds)
    # ```
    def handshake_timeout(duration : Time::Span) : self
      @settings.handshake_timeout = duration.total_nanoseconds.to_u64
      self
    end

    # Get the handshake timeout
    def handshake_timeout : Time::Span
      Time::Span.new(nanoseconds: @settings.handshake_timeout.to_i64)
    end

    # Set the ACK threshold
    #
    # ```
    # settings.ack_thresh(2)
    # ```
    def ack_thresh(threshold : Int32) : self
      @settings.ack_thresh = LibC::SizeT.new(threshold)
      self
    end

    # Get the ACK threshold
    def ack_thresh : Int32
      @settings.ack_thresh.to_i
    end

    # Disable TX UDP payload size shaping
    #
    # ```
    # settings.no_tx_udp_payload_size_shaping(true)
    # ```
    def no_tx_udp_payload_size_shaping(disable : Bool) : self
      @settings.no_tx_udp_payload_size_shaping = disable ? 1_u8 : 0_u8
      self
    end

    # Get whether TX UDP payload size shaping is disabled
    def no_tx_udp_payload_size_shaping? : Bool
      @settings.no_tx_udp_payload_size_shaping != 0
    end

    # Set the original QUIC version
    #
    # ```
    # settings.original_version(LibNgtcp2::NGTCP2_PROTO_VER_V1)
    # ```
    def original_version(version : UInt32) : self
      @settings.original_version = version
      self
    end

    # Get the original QUIC version
    def original_version : UInt32
      @settings.original_version
    end

    # Disable Path MTU Discovery
    #
    # ```
    # settings.no_pmtud(true)
    # ```
    def no_pmtud(disable : Bool) : self
      @settings.no_pmtud = disable ? 1_u8 : 0_u8
      self
    end

    # Get whether PMTUD is disabled
    def no_pmtud? : Bool
      @settings.no_pmtud != 0
    end

    # Set the initial packet number
    #
    # ```
    # settings.initial_pkt_num(100)
    # ```
    def initial_pkt_num(pkt_num : UInt32) : self
      @settings.initial_pkt_num = pkt_num
      self
    end

    # Get the initial packet number
    def initial_pkt_num : UInt32
      @settings.initial_pkt_num
    end

    # Set the glitch rate limit burst
    #
    # ```
    # settings.glitch_ratelim_burst(1000)
    # ```
    def glitch_ratelim_burst(burst : UInt64) : self
      @settings.glitch_ratelim_burst = burst
      self
    end

    # Get the glitch rate limit burst
    def glitch_ratelim_burst : UInt64
      @settings.glitch_ratelim_burst
    end

    # Set the glitch rate limit rate
    #
    # ```
    # settings.glitch_ratelim_rate(100)
    # ```
    def glitch_ratelim_rate(rate : UInt64) : self
      @settings.glitch_ratelim_rate = rate
      self
    end

    # Get the glitch rate limit rate
    def glitch_ratelim_rate : UInt64
      @settings.glitch_ratelim_rate
    end

    # Set the QLOG write callback
    #
    # Callback is invoked when QLOG data should be written.
    # The callback receives: conn pointer, flags, data pointer, data length.
    #
    # ```
    # qlog_callback = ->(conn : Void*, flags : UInt32, data : Void*, datalen : LibC::SizeT) {
    #   # Write QLOG data
    # }
    # settings.qlog_write(qlog_callback)
    # ```
    def qlog_write(callback : LibNgtcp2::QlogWrite) : self
      @settings.qlog_write = callback
      self
    end

    # Set the log printf callback
    #
    # Callback is invoked for debug logging output.
    #
    # ```
    # log_callback = ->(user_data : Void*, fmt : UInt8*) {
    #   # Handle log output
    # }
    # settings.log_printf(log_callback)
    # ```
    def log_printf(callback : Void*) : self
      @settings.log_printf = callback
      self
    end

    # Set address validation token
    #
    # Sets a token for address validation (Retry or NEW_TOKEN).
    #
    # Parameters:
    # - token: Token bytes
    # - token_type: Type of token (RETRY or NEW_TOKEN)
    #
    # ```
    # settings.token(token_bytes, LibNgtcp2::TokenType::NEW_TOKEN)
    # ```
    @token_buf : Bytes? = nil
    @preferred_versions_buf : Array(UInt32)? = nil
    @available_versions_buf : Array(UInt32)? = nil
    @pmtud_probes_buf : Array(UInt16)? = nil

    def token(token : Bytes, token_type : LibNgtcp2::TokenType) : self
      @token_buf = token
      @settings.token = token.to_unsafe
      @settings.tokenlen = LibC::SizeT.new(token.size)
      @settings.token_type = token_type
      self
    end

    # Get the token type
    def token_type : LibNgtcp2::TokenType
      @settings.token_type
    end

    # Set custom random context
    #
    # Provides a custom random number generator context.
    #
    # ```
    # rand_ctx = LibNgtcp2::RandCtx.new
    # rand_ctx.native_handle = my_rng_context
    # settings.rand_ctx(rand_ctx)
    # ```
    def rand_ctx(ctx : LibNgtcp2::RandCtx) : self
      @settings.rand_ctx = ctx
      self
    end

    # Set preferred QUIC versions
    #
    # Sets the list of QUIC versions this endpoint prefers, in order of preference.
    #
    # ```
    # settings.preferred_versions([
    #   LibNgtcp2::NGTCP2_PROTO_VER_V1,
    #   LibNgtcp2::NGTCP2_PROTO_VER_V2,
    # ])
    # ```
    def preferred_versions(versions : Array(UInt32)) : self
      @preferred_versions_buf = versions
      @settings.preferred_versions = versions.to_unsafe
      @settings.preferred_versionslen = LibC::SizeT.new(versions.size)
      self
    end

    # Set available QUIC versions
    #
    # Sets the list of QUIC versions this endpoint can support.
    #
    # ```
    # settings.available_versions([
    #   LibNgtcp2::NGTCP2_PROTO_VER_V1,
    #   LibNgtcp2::NGTCP2_PROTO_VER_V2,
    # ])
    # ```
    def available_versions(versions : Array(UInt32)) : self
      @available_versions_buf = versions
      @settings.available_versions = versions.to_unsafe
      @settings.available_versionslen = LibC::SizeT.new(versions.size)
      self
    end

    # Set Path MTU Discovery probe sizes
    #
    # Sets custom probe sizes for PMTUD. Probes are sent in order.
    #
    # ```
    # settings.pmtud_probes([1200_u16, 1400_u16, 1500_u16])
    # ```
    def pmtud_probes(probes : Array(UInt16)) : self
      @pmtud_probes_buf = probes
      @settings.pmtud_probes = probes.to_unsafe
      @settings.pmtud_probeslen = LibC::SizeT.new(probes.size)
      self
    end

    # Returns pointer for FFI integration
    #
    # This allows Settings to be passed directly to ngtcp2 functions.
    def to_unsafe : Pointer(LibNgtcp2::Settings)
      pointerof(@settings)
    end
  end
end
