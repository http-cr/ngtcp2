module Ngtcp2
  # The unprotected part of a QUIC packet header. See `Packet.accept`.
  struct PacketHeader
    getter type : PacketType
    # Zero for short header packets.
    getter version : UInt32
    getter dcid : ConnectionID
    # Empty for short header packets.
    getter scid : ConnectionID
    # The address validation token of an Initial packet. Empty if there is none.
    getter token : Bytes

    # :nodoc:
    def initialize(native : LibNgtcp2::PktHd)
      @type = PacketType.new(native.type)
      @version = native.version
      @dcid = ConnectionID.new(native.dcid)
      @scid = ConnectionID.new(native.scid)
      @token = native.tokenlen == 0 ? Bytes.empty : Bytes.new(native.token, native.tokenlen).dup
    end
  end
end
