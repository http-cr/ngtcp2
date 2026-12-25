module Ngtcp2
  # Error codes returned by ngtcp2. See `LibraryError#code`.
  enum ErrorCode
    InvalidArgument            = -201
    NoBuffer                   = -202
    Protocol                   = -203
    InvalidState               = -204
    AckFrame                   = -205
    StreamIDBlocked            = -206
    StreamInUse                = -207
    StreamDataBlocked          = -208
    FlowControl                = -209
    ConnectionIDLimit          = -210
    StreamLimit                = -211
    FinalSize                  = -212
    Crypto                     = -213
    PacketNumberExhausted      = -214
    RequiredTransportParam     = -215
    MalformedTransportParam    = -216
    FrameEncoding              = -217
    Decrypt                    = -218
    StreamShutWrite            = -219
    StreamNotFound             = -220
    StreamState                = -221
    ReceivedVersionNegotiation = -222
    Closing                    = -223
    Draining                   = -224
    TransportParam             = -225
    DiscardPacket              = -226
    ConnectionIDBlocked        = -227
    Internal                   = -228
    CryptoBufferExceeded       = -229
    WriteMore                  = -230
    Retry                      = -231
    DropConnection             = -232
    AeadLimitReached           = -233
    NoViablePath               = -234
    VersionNegotiation         = -235
    HandshakeTimeout           = -236
    VersionNegotiationFailure  = -237
    IdleClose                  = -238
    Fatal                      = -500
    NoMemory                   = -501
    CallbackFailure            = -502
    ExcessiveLoad              = -503
  end
end
