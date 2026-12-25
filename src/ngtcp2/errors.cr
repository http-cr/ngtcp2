module Ngtcp2
  # Base class of the errors raised by this shard, except `ArgumentError`.
  class Error < Exception
  end

  # The installed ngtcp2 or OpenSSL cannot be used.
  class IncompatibleLibraryError < Error
  end

  # A `Connection` was used after `Connection#destroy`.
  class DestroyedError < Error
    def initialize(message = "Connection is destroyed")
      super(message)
    end
  end

  # A method was called at a time when it is not allowed, for example
  # `Connection#read_packet` from inside a callback.
  class InvalidStateError < Error
  end

  # A callback raised. `#cause` is the original exception. The connection can
  # only be closed.
  class CallbackError < Error
    def initialize(cause : Exception)
      super("Callback raised #{cause.class}: #{cause.message}", cause)
    end
  end

  # ngtcp2 returned an error. Subclasses exist for the codes that call for a
  # specific reaction; `CloseInfo.for` says what to tell the peer.
  class LibraryError < Error
    getter code : ErrorCode

    def initialize(@code : ErrorCode, message : String? = nil)
      super(message || String.new(LibNgtcp2.strerror(@code)))
    end

    # The transport error code that describes this error to the peer.
    def transport_error_code : UInt64
      LibNgtcp2.err_infer_quic_transport_error_code(@code)
    end

    # :nodoc:
    def self.for(status : Int) : LibraryError
      code = ErrorCode.new(status.to_i32)
      case code
      when .draining?                                            then DrainingError.new(code)
      when .closing?                                             then ClosingError.new(code)
      when .drop_connection?                                     then DropConnectionError.new(code)
      when .retry?                                               then RetryRequiredError.new(code)
      when .idle_close?                                          then IdleTimeoutError.new(code)
      when .handshake_timeout?                                   then HandshakeTimeoutError.new(code)
      when .received_version_negotiation?, .version_negotiation? then VersionNegotiationError.new(code)
      when .stream_id_blocked?                                   then StreamLimitError.new(code)
      when .stream_not_found?                                    then StreamNotFoundError.new(code)
      else                                                            LibraryError.new(code)
      end
    end
  end

  # The peer closed the connection, or reset it statelessly. Send nothing more;
  # see `Connection#remote_close`.
  class DrainingError < LibraryError
  end

  # This side has already sent CONNECTION_CLOSE.
  class ClosingError < LibraryError
  end

  # A server connection must be discarded without sending anything.
  class DropConnectionError < LibraryError
  end

  # The server should discard the connection and send a Retry packet
  # (`Packet.write_retry`).
  class RetryRequiredError < LibraryError
  end

  # The idle timeout expired. Discard the connection without sending anything.
  class IdleTimeoutError < LibraryError
  end

  # The handshake did not complete within `Settings#handshake_timeout`.
  class HandshakeTimeoutError < LibraryError
  end

  # The server does not speak the version the client chose. The versions it
  # offers were passed to `Callbacks#on_version_negotiation`.
  class VersionNegotiationError < LibraryError
  end

  # The peer's limit on the number of streams is reached. See
  # `Callbacks#on_extend_max_local_streams_bidi`.
  class StreamLimitError < LibraryError
  end

  # The stream does not exist, or is closed already.
  class StreamNotFoundError < LibraryError
  end

  # The TLS handshake failed.
  class CryptoError < LibraryError
    # The TLS alert sent to the peer.
    getter alert : UInt8

    def initialize(@alert : UInt8, detail : String? = nil)
      description = String.new(LibOpenSSLExt.alert_desc_string_long(@alert.to_i32))
      message = "TLS alert #{@alert} (#{description})"
      message += ": #{detail}" if detail
      super(ErrorCode::Crypto, message)
    end

    def transport_error_code : UInt64
      TransportErrorCode::CryptoError.value | @alert
    end
  end

  # The peer's certificate was not accepted. `#alert` says why.
  class CertificateError < CryptoError
  end

  Runtime.check
end
