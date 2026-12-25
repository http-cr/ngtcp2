module Ngtcp2
  # QUIC transport error codes (RFC 9000 section 20.1).
  enum TransportErrorCode : UInt64
    NoError                 =     0
    InternalError           =     1
    ConnectionRefused       =     2
    FlowControlError        =     3
    StreamLimitError        =     4
    StreamStateError        =     5
    FinalSizeError          =     6
    FrameEncodingError      =     7
    TransportParameterError =     8
    ConnectionIDLimitError  =     9
    ProtocolViolation       =   0xa
    InvalidToken            =   0xb
    ApplicationError        =   0xc
    CryptoBufferExceeded    =   0xd
    KeyUpdateError          =   0xe
    AeadLimitReached        =   0xf
    NoViablePath            =  0x10
    VersionNegotiationError =  0x11
    CryptoError             = 0x100
  end
end
