module Ngtcp2
  # What a packet writing method did. See `WriteResult`.
  enum WriteStatus
    # A packet of `WriteResult#size` bytes is ready to be sent.
    Packet = 0
    # There is nothing to send, or congestion control or pacing forbids it.
    Idle = 1
    # The packet has room left: keep writing into the same buffer.
    More = 2
    # The stream has no flow control credit. Other streams may have.
    StreamDataBlocked = 3
    # The write side of the stream is closed or reset.
    StreamShutWrite = 4
    # The stream does not exist (any more).
    StreamNotFound = 5
  end
end
