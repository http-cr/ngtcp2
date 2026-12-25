module Ngtcp2
  # The keys a packet is protected with.
  enum EncryptionLevel
    Initial   = 0
    Handshake = 1
    # Application data after the handshake.
    OneRTT = 2
    # Early data.
    ZeroRTT = 3
  end
end
