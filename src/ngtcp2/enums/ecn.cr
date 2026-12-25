module Ngtcp2
  # Explicit Congestion Notification codepoints, as found in the IP header.
  enum ECN : UInt8
    NotECT = 0
    ECT1   = 1
    ECT0   = 2
    CE     = 3
  end
end
