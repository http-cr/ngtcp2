module Ngtcp2
  # Congestion control algorithms, for `Settings#congestion_control`.
  enum CongestionControl
    Reno  = 0
    Cubic = 1
    # BBRv3.
    BBR = 2
  end
end
