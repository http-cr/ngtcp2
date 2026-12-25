module Ngtcp2
  # What happened to a connection ID the peer issued.
  enum ConnectionIDStatus
    # It is now used on a path.
    Activate = 0
    # It is no longer used.
    Deactivate = 1
  end
end
