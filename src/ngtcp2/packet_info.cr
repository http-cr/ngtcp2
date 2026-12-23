module Ngtcp2
  # Wrapper for ngtcp2_pkt_info
  #
  # Packet information including ECN (Explicit Congestion Notification) bits.
  # ECN allows endpoints to signal congestion without dropping packets, improving
  # network efficiency and responsiveness.
  #
  # ## ECN Overview
  #
  # ECN uses two bits in the IP header to mark packets:
  # - `NotEct` - Not ECN-Capable Transport (default, no ECN support)
  # - `Ect0` - ECN Capable Transport(0) - packet capable of ECN
  # - `Ect1` - ECN Capable Transport(1) - packet capable of ECN
  # - `Ce` - Congestion Experienced - indicates congestion detected by router
  #
  # When a router experiences congestion, it marks ECN-capable packets with `Ce`
  # instead of dropping them. The receiver then signals this back to the sender
  # via ACK frames, allowing the sender to reduce its sending rate proactively.
  #
  # ## Usage Example
  #
  # ```
  # # Create packet info with ECN capability
  # pkt_info = Ngtcp2::PacketInfo.new(LibNgtcp2::Ecn::Ect0)
  #
  # # Read a packet and extract ECN information
  # path = Ngtcp2::PathStorage.new
  # pkt_info = Ngtcp2::PacketInfo.new
  # reference = Time.instant
  # timestamp = (Time.instant - reference).total_nanoseconds.to_u64
  #
  # bytes_read = connection.read_packet(path, packet_data, timestamp, pkt_info)
  #
  # # Check if congestion was experienced
  # if pkt_info.ecn == LibNgtcp2::Ecn::Ce
  #   puts "Congestion detected on network path"
  # end
  #
  # # Check if ECN is enabled for this packet
  # if pkt_info.ecn_enabled?
  #   puts "ECN is active: #{pkt_info.ecn}"
  # end
  # ```
  class PacketInfo
    @pkt_info : LibNgtcp2::PktInfo

    # Creates a new `PacketInfo` with the specified ECN marking.
    #
    # ECN values:
    # - `NotEct` - Not ECN-Capable (default)
    # - `Ect0` - ECN Capable Transport(0)
    # - `Ect1` - ECN Capable Transport(1)
    # - `Ce` - Congestion Experienced
    #
    # ```
    # pkt_info = Ngtcp2::PacketInfo.new
    # ect_info = Ngtcp2::PacketInfo.new(Ngtcp2::LibNgtcp2::Ecn::Ect0)
    # ```
    def initialize(ecn : LibNgtcp2::Ecn = LibNgtcp2::Ecn::NotEct)
      @pkt_info = LibNgtcp2::PktInfo.new(ecn: ecn.value)
    end

    # Gets the ECN (Explicit Congestion Notification) bits from the packet.
    #
    # Returns the ECN marking that indicates congestion status:
    # - `NotEct` - Packet does not support ECN
    # - `Ect0`/`Ect1` - ECN-capable packet, no congestion
    # - `Ce` - Congestion experienced by network
    #
    # ```
    # pkt_info = Ngtcp2::PacketInfo.new
    # pkt_info.ecn # => Ngtcp2::LibNgtcp2::Ecn::NotEct
    # ```
    def ecn : LibNgtcp2::Ecn
      LibNgtcp2::Ecn.from_value(@pkt_info.ecn)
    end

    # Sets the ECN bits for the packet.
    #
    # Use this to mark outgoing packets as ECN-capable or to record
    # congestion information from received packets.
    #
    # ```
    # pkt_info = Ngtcp2::PacketInfo.new
    # pkt_info.ecn = Ngtcp2::LibNgtcp2::Ecn::Ect0
    # ```
    def ecn=(value : LibNgtcp2::Ecn)
      @pkt_info.ecn = value.value
    end

    # Checks if ECN is enabled for this packet.
    #
    # Returns `true` if the packet has any ECN marking other than `NotEct`,
    # meaning the packet participates in ECN-based congestion signaling.
    #
    # ```
    # pkt_info = Ngtcp2::PacketInfo.new(Ngtcp2::LibNgtcp2::Ecn::Ect0)
    # pkt_info.ecn_enabled? # => true
    # ```
    def ecn_enabled? : Bool
      ecn != LibNgtcp2::Ecn::NotEct
    end

    # :nodoc:
    # Returns the raw packet info pointer for FFI integration.
    #
    # This is used internally to pass packet info to ngtcp2 C functions.
    #
    # ```
    # pkt_info = Ngtcp2::PacketInfo.new
    # raw_ptr = pkt_info.to_unsafe
    # ```
    def to_unsafe : Pointer(LibNgtcp2::PktInfo)
      pointerof(@pkt_info)
    end
  end
end
