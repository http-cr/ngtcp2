module Ngtcp2
  # Why a connection closed. See `CloseInfo`.
  enum CloseType
    # A QUIC transport error, including `TransportErrorCode::NoError`.
    Transport = 0
    # An error code defined by the application protocol.
    Application = 1
    # The endpoints share no QUIC version.
    VersionNegotiation = 2
    # The idle timeout expired.
    IdleClose = 3
    # The connection was dropped without a word.
    DropConnection = 4
    # The server demanded address validation.
    Retry = 5
  end
end
