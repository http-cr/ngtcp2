module Ngtcp2
  # The kinds of token an Initial packet can carry.
  enum TokenType
    Unknown = 0
    # From a Retry packet.
    Retry = 1
    # From a NEW_TOKEN frame of an earlier connection.
    NewToken = 2
  end
end
