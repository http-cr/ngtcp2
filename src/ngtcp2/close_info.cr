module Ngtcp2
  # Why a connection is closed: what CONNECTION_CLOSE says. See
  # `Connection#write_close`, `Connection#local_close` and
  # `Connection#remote_close`.
  #
  # ```
  # Ngtcp2::CloseInfo.transport(:no_error)
  # Ngtcp2::CloseInfo.application(0x100, "bye").reason_string # => "bye"
  # ```
  struct CloseInfo
    getter type : CloseType
    # A `TransportErrorCode` or an application error code, depending on `#type`.
    getter error_code : UInt64
    # The type of the frame that caused a transport error, if the peer said so.
    getter frame_type : UInt64
    # An explanation for humans, as sent. Peers can send anything.
    getter reason : Bytes

    # :nodoc:
    def initialize(@type, @error_code, @reason = Bytes.empty, @frame_type = 0_u64)
    end

    # A transport error, or `:no_error` for a normal close.
    def self.transport(error_code : TransportErrorCode, reason : String = "") : self
      transport(error_code.value, reason)
    end

    # :ditto:
    def self.transport(error_code : Int, reason : String = "") : self
      new(CloseType::Transport, Ngtcp2.varint(error_code, "error_code"), reason.to_slice)
    end

    # An error defined by the application protocol.
    def self.application(error_code : Int, reason : String = "") : self
      new(CloseType::Application, Ngtcp2.varint(error_code, "error_code"), reason.to_slice)
    end

    # The close that tells the peer about *error*, which one of the methods of
    # `Connection` raised. Nil if nothing must be sent: the peer closed the
    # connection, the idle timeout expired, or it is to be dropped or retried.
    #
    # The reason sent for a `CallbackError` does not include its message.
    def self.for(error : Exception) : self?
      case error
      when DrainingError, ClosingError, DropConnectionError, RetryRequiredError, IdleTimeoutError, VersionNegotiationError
        nil
      when LibraryError
        transport(error.transport_error_code)
      else
        transport(TransportErrorCode::InternalError)
      end
    end

    # :nodoc:
    def self.from(native : LibNgtcp2::CcErr*) : self
      value = native.value
      reason = value.reasonlen == 0 ? Bytes.empty : Bytes.new(value.reason, value.reasonlen).dup
      new(value.type, value.error_code, reason, value.frame_type)
    end

    # `#error_code` as one of the codes of RFC 9000, if it is a transport error
    # and one of them. TLS alerts all count as `TransportErrorCode::CryptoError`.
    def transport_error : TransportErrorCode?
      return unless @type.transport?
      return TransportErrorCode::CryptoError if tls_alert
      TransportErrorCode.from_value?(@error_code)
    end

    # The TLS alert, if a failed handshake was the reason.
    def tls_alert : UInt8?
      @error_code.to_u8! if @type.transport? && (@error_code & ~0xff_u64) == TransportErrorCode::CryptoError.value
    end

    # `#reason`, with invalid UTF-8 replaced.
    def reason_string : String
      String.new(@reason).scrub
    end

    def to_s(io : IO) : Nil
      io << @type << " error 0x"
      @error_code.to_s(io, 16)
      transport_error.try { |error| io << " (" << error << ')' }
      io << ": " << reason_string unless @reason.empty?
    end

    # :nodoc:
    #
    # Cuts off the reason, but not inside of a character.
    def with_reason_limit(size : Int32) : self
      return self if @reason.size <= size
      while size > 0 && @reason[size] & 0xc0 == 0x80
        size -= 1
      end
      CloseInfo.new(@type, @error_code, @reason[0, size], @frame_type)
    end

    # :nodoc:
    #
    # Points to the reason of this object.
    def to_native : LibNgtcp2::CcErr
      native = LibNgtcp2::CcErr.new
      native.type = @type
      native.error_code = @error_code
      native.frame_type = @frame_type
      native.reason = @reason.to_unsafe
      native.reasonlen = @reason.size
      native
    end
  end
end
