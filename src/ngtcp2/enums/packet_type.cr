module Ngtcp2
  # QUIC packet types, with the values ngtcp2 gives them.
  enum PacketType : UInt8
    VersionNegotiation = 0x80
    StatelessReset     = 0x81
    Initial            = 0x10
    ZeroRTT            = 0x11
    Handshake          = 0x12
    Retry              = 0x13
    OneRTT             = 0x40
  end
end
