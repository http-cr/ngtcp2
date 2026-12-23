module Ngtcp2
  # Crystal wrapper for `ngtcp2_settings` with a fluent builder pattern.
  #
  # Provides sensible defaults from `ngtcp2_settings_default_versioned` and
  # chainable configuration methods for congestion control, timeouts, PMTUD,
  # version negotiation, and logging callbacks.
  #
  # ```
  # settings = Ngtcp2::Settings.new
  #   .initial_rtt(25.milliseconds)
  #   .handshake_timeout(10.seconds)
  #   .max_tx_udp_payload_size(1200)
  # ```
  class Settings
    # Default UDP packet buffer size in bytes (1452 bytes for IPv4 over 1500-byte MTU).
    DEFAULT_PACKET_BUFFER = 1452

    @settings : LibNgtcp2::Settings
    @token_buf : Bytes? = nil
    @preferred_versions_buf : Array(UInt32)? = nil
    @available_versions_buf : Array(UInt32)? = nil
    @pmtud_probes_buf : Array(UInt16)? = nil

    # Creates a new `Settings` instance initialized with ngtcp2 library defaults.
    #
    # ```
    # settings = Ngtcp2::Settings.new
    # ```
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

    # Returns the configured congestion control algorithm.
    #
    # ```
    # settings.congestion_control
    # ```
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

    # Returns the maximum UDP payload size for transmission (defaults to `DEFAULT_PACKET_BUFFER`).
    #
    # ```
    # settings.max_tx_udp_payload_size # => 1452
    # ```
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

    # Returns the configured initial timestamp in nanoseconds.
    #
    # ```
    # settings.initial_timestamp
    # ```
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

    # Returns the initial RTT estimate as a `Time::Span`.
    #
    # ```
    # settings.initial_rtt
    # ```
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

    # Returns the maximum connection-level receive window size in bytes.
    #
    # ```
    # settings.max_window
    # ```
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

    # Returns the maximum per-stream receive window size in bytes.
    #
    # ```
    # settings.max_stream_window
    # ```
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

    # Returns the configured handshake timeout as a `Time::Span`.
    #
    # ```
    # settings.handshake_timeout
    # ```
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

    # Returns the ACK threshold (number of ACK-eliciting packets before sending an immediate ACK).
    #
    # ```
    # settings.ack_thresh
    # ```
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

    # Returns `true` if TX UDP payload size shaping is disabled.
    #
    # ```
    # settings.no_tx_udp_payload_size_shaping?
    # ```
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

    # Returns the original QUIC version offered by the client.
    #
    # ```
    # settings.original_version
    # ```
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

    # Returns `true` if Path MTU Discovery (PMTUD) is disabled.
    #
    # ```
    # settings.no_pmtud?
    # ```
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

    # Returns the configured initial packet number.
    #
    # ```
    # settings.initial_pkt_num
    # ```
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

    # Returns the glitch rate-limiter burst limit.
    #
    # ```
    # settings.glitch_ratelim_burst
    # ```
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

    # Returns the glitch rate-limiter refill rate.
    #
    # ```
    # settings.glitch_ratelim_rate
    # ```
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

    # Sets an address validation *token* (`Retry` or `NewToken`) for the connection.
    #
    # ```
    # settings.token(token_bytes, Ngtcp2::LibNgtcp2::TokenType::NewToken)
    # ```
    def token(token : Bytes, token_type : LibNgtcp2::TokenType) : self
      @token_buf = token
      @settings.token = token.to_unsafe
      @settings.tokenlen = LibC::SizeT.new(token.size)
      @settings.token_type = token_type
      self
    end

    # Returns the configured address validation token type.
    #
    # ```
    # settings.token_type
    # ```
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

    # :nodoc:
    # Returns a pointer to the underlying `LibNgtcp2::Settings` struct for FFI integration.
    #
    # ```
    # raw_ptr = settings.to_unsafe
    # ```
    def to_unsafe : Pointer(LibNgtcp2::Settings)
      pointerof(@settings)
    end
  end
end
