module Ngtcp2
  # What became of 0-RTT data. See `Connection#early_data_status`.
  enum EarlyDataStatus
    # The client did not offer early data.
    NotOffered = 0
    # Offered; the server has not answered yet.
    Pending = 1
    # The server rejected it. Everything sent has to be sent again.
    Rejected = 2
    Accepted = 3
  end
end
