module Ngtcp2
  # Local settings of a `Connection`. None of them are sent to the peer; see
  # `TransportParams` for those. A `Settings` can be shared by any number of
  # connections: they copy it.
  #
  # ```
  # settings = Ngtcp2::Settings.new
  # settings.congestion_control = :bbr
  # settings.handshake_timeout = 10.seconds
  # ```
  #
  # Values are checked when they are assigned; what depends on other arguments
  # is checked when a connection is created. Both raise `ArgumentError`.
  class Settings
    @native : LibNgtcp2::Settings

    # The versions this side prefers for compatible version negotiation
    # (RFC 9368), best first. A client has to include the version it starts
    # with. Empty means no preference.
    getter preferred_versions = [] of UInt32

    # The versions announced as available. Empty means the preferred versions
    # or, for want of these, the version of the connection.
    getter available_versions = [] of UInt32

    # UDP payload sizes to try in path MTU discovery, in order. Empty means
    # ngtcp2's defaults.
    getter pmtud_probes = [] of UInt16

    def initialize
      @native = uninitialized LibNgtcp2::Settings
      LibNgtcp2.settings_default(LibNgtcp2::SETTINGS_VERSION, pointerof(@native))
    end

    def congestion_control : CongestionControl
      @native.cc_algo
    end

    def congestion_control=(value : CongestionControl)
      @native.cc_algo = value
    end

    # The round-trip time assumed until one is measured.
    def initial_rtt : Time::Span
      Ngtcp2.span(@native.initial_rtt)
    end

    def initial_rtt=(value : Time::Span)
      raise ArgumentError.new("initial_rtt must be positive") unless value.positive?
      @native.initial_rtt = Ngtcp2.nanoseconds(value)
      value
    end

    # Bounds the size of the datagrams sent. Path MTU discovery stays below it.
    def max_tx_udp_payload_size : Int32
      @native.max_tx_udp_payload_size.to_i32
    end

    def max_tx_udp_payload_size=(value : Int)
      unless MIN_UDP_PAYLOAD_SIZE <= value <= MAX_UDP_PAYLOAD_SIZE
        raise ArgumentError.new("max_tx_udp_payload_size out of range: #{value}")
      end
      @native.max_tx_udp_payload_size = value
      value
    end

    # Whether datagrams stay at 1200 bytes until path MTU discovery finds a
    # larger size to work. When false they are as large as
    # `#max_tx_udp_payload_size` and the peer allow, which is for paths of
    # known MTU.
    def udp_payload_size_shaping? : Bool
      @native.no_tx_udp_payload_size_shaping == 0
    end

    def udp_payload_size_shaping=(value : Bool)
      @native.no_tx_udp_payload_size_shaping = value ? 0_u8 : 1_u8
      value
    end

    # Enables flow control auto-tuning of the connection window up to this
    # size. Zero, the default, disables it.
    def max_window : UInt64
      @native.max_window
    end

    def max_window=(value : Int)
      @native.max_window = Ngtcp2.varint(value, "max_window")
      value
    end

    # Enables flow control auto-tuning of stream windows up to this size. Zero,
    # the default, disables it.
    def max_stream_window : UInt64
      @native.max_stream_window
    end

    def max_stream_window=(value : Int)
      @native.max_stream_window = Ngtcp2.varint(value, "max_stream_window")
      value
    end

    # How many ack-eliciting packets are received before an ACK is sent at once.
    def ack_threshold : Int32
      @native.ack_thresh.to_i32
    end

    def ack_threshold=(value : Int)
      raise ArgumentError.new("ack_threshold out of range: #{value}") unless 1 <= value <= Int32::MAX
      @native.ack_thresh = value
      value
    end

    # How long the handshake may take before `Connection#handle_expiry` raises
    # `HandshakeTimeoutError`. Nil, the default, means no limit.
    def handshake_timeout : Time::Span?
      Ngtcp2.span(@native.handshake_timeout) unless @native.handshake_timeout == UInt64::MAX
    end

    def handshake_timeout=(value : Time::Span?)
      @native.handshake_timeout = value ? Ngtcp2.nanoseconds(value) : UInt64::MAX
      value
    end

    # Whether path MTU discovery is done. It is by default.
    def pmtud? : Bool
      @native.no_pmtud == 0
    end

    def pmtud=(value : Bool)
      @native.no_pmtud = value ? 0_u8 : 1_u8
      value
    end

    def pmtud_probes=(values : Enumerable(Int))
      @pmtud_probes = values.to_a.map do |value|
        unless MIN_UDP_PAYLOAD_SIZE < value <= MAX_UDP_PAYLOAD_SIZE
          raise ArgumentError.new("Path MTU probe size out of range: #{value}")
        end
        value.to_u16
      end
      values
    end

    def preferred_versions=(values : Enumerable(UInt32))
      values.each do |version|
        raise ArgumentError.new("Unsupported version: 0x#{version.to_s(16)}") unless Ngtcp2.supported_version?(version)
      end
      @preferred_versions = values.to_a
      values
    end

    def available_versions=(values : Enumerable(UInt32))
      values.each do |version|
        unless Ngtcp2.supported_version?(version) || Ngtcp2.reserved_version?(version)
          raise ArgumentError.new("Unsupported version: 0x#{version.to_s(16)}")
        end
      end
      @available_versions = values.to_a
      values
    end

    # For a client that reconnects because of a Version Negotiation packet: the
    # version it tried first. Lets the server detect a downgrade attack.
    def original_version : UInt32?
      @native.original_version unless @native.original_version == 0
    end

    def original_version=(value : UInt32?)
      @native.original_version = value || 0_u32
      value
    end

    # The first packet number used.
    def initial_packet_number : UInt32
      @native.initial_pkt_num
    end

    def initial_packet_number=(value : Int)
      raise ArgumentError.new("initial_packet_number out of range: #{value}") unless 0 <= value <= Int32::MAX
      @native.initial_pkt_num = value.to_u32
      value
    end

    # Peers that keep doing suspicious but legal things are disconnected with
    # `ErrorCode::ExcessiveLoad`: each spends a token, of which there are at most
    # this many, refilled at `#glitch_rate_limit` per second.
    def glitch_rate_limit_burst : UInt64
      @native.glitch_ratelim_burst
    end

    def glitch_rate_limit_burst=(value : Int)
      @native.glitch_ratelim_burst = value.to_u64
      value
    end

    # See `#glitch_rate_limit_burst`.
    def glitch_rate_limit : UInt64
      @native.glitch_ratelim_rate
    end

    def glitch_rate_limit=(value : Int)
      @native.glitch_ratelim_rate = value.to_u64
      value
    end

    # :nodoc:
    #
    # The arrays pointed to belong to this object; ngtcp2 copies them.
    def to_native : LibNgtcp2::Settings
      native = @native
      unless @preferred_versions.empty?
        native.preferred_versions = @preferred_versions.to_unsafe
        native.preferred_versionslen = @preferred_versions.size
      end
      unless @available_versions.empty?
        native.available_versions = @available_versions.to_unsafe
        native.available_versionslen = @available_versions.size
      end
      unless @pmtud_probes.empty?
        native.pmtud_probes = @pmtud_probes.to_unsafe
        native.pmtud_probeslen = @pmtud_probes.size
      end
      native
    end
  end
end
