module Ngtcp2
  # Wrapper for `ngtcp2_ccerr`.
  #
  # Connection close error information used when closing a QUIC connection.
  # This includes the error type, error code, optional frame type, and reason phrase.
  #
  # ```
  # ccerr = Ngtcp2::ConnectionCloseError.new
  # ccerr.set_application_error(0x0100_u64, "Closing gracefully")
  # ```
  class ConnectionCloseError
    @ccerr : LibNgtcp2::CcErr
    @reason_buffer : Bytes?

    # Creates a new `ConnectionCloseError` initialized to a default transport no-error state.
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new
    # ccerr.error_code # => 0_u64
    # ```
    def initialize
      @ccerr = LibNgtcp2::CcErr.new(
        type: LibNgtcp2::CcErrType::Transport,
        error_code: 0_u64,
        frame_type: 0_u64,
        reason: Pointer(UInt8).null,
        reasonlen: 0_u64
      )
      LibNgtcp2.ngtcp2_ccerr_default(pointerof(@ccerr))
    end

    # Create a ConnectionCloseError from a library error code
    #
    # ```
    # ccerr = ConnectionCloseError.from_liberr(
    #   LibNgtcp2::LibError::Proto.value,
    #   "Protocol violation"
    # )
    # ```
    def self.from_liberr(liberr : Int32, reason : String? = nil) : ConnectionCloseError
      new.set_liberr(liberr, reason)
    end

    # Create a ConnectionCloseError from a TLS alert
    #
    # ```
    # ccerr = ConnectionCloseError.from_tls_alert(
    #   0x28_u8, # handshake_failure
    #   "TLS handshake failed"
    # )
    # ```
    def self.from_tls_alert(tls_alert : UInt8, reason : String? = nil) : ConnectionCloseError
      new.set_tls_alert(tls_alert, reason)
    end

    # Returns the error type (`Transport`, `Application`, `TransportBound`, or `IdleClose`).
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new
    # ccerr.type # => Ngtcp2::LibNgtcp2::CcErrType::Transport
    # ```
    def type : LibNgtcp2::CcErrType
      @ccerr.type
    end

    # Returns the numeric QUIC transport or application error code.
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new.set_application_error(42_u64, "done")
    # ccerr.error_code # => 42_u64
    # ```
    def error_code : UInt64
      @ccerr.error_code
    end

    # Returns the offending QUIC frame type associated with a transport error, or `0` if not applicable.
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new
    # ccerr.frame_type # => 0_u64
    # ```
    def frame_type : UInt64
      @ccerr.frame_type
    end

    # Returns the UTF-8 reason phrase, or `nil` if no reason was set.
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new.set_application_error(0_u64, "goodbye")
    # ccerr.reason # => "goodbye"
    # ```
    def reason : String?
      return if @ccerr.reason.null? || @ccerr.reasonlen == 0
      String.new(@ccerr.reason, @ccerr.reasonlen)
    end

    # Configures this object with a QUIC transport *error_code* and optional *reason* phrase.
    #
    # Returns `self` for method chaining.
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new
    # ccerr.set_transport_error(0x0a_u64, "Protocol violation")
    # ```
    def set_transport_error(error_code : UInt64, reason : String? = nil)
      set_reason(reason)
      LibNgtcp2.ngtcp2_ccerr_set_transport_error(
        pointerof(@ccerr),
        error_code,
        @reason_buffer.try(&.to_unsafe) || Pointer(UInt8).null,
        @reason_buffer.try(&.size) || 0_u64
      )
      self
    end

    # Configures this object from an ngtcp2 library error code (*liberr*) and optional *reason* phrase.
    #
    # Returns `self` for method chaining.
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new
    # ccerr.set_liberr(-201, "Invalid argument")
    # ```
    def set_liberr(liberr : Int32, reason : String? = nil)
      set_reason(reason)
      LibNgtcp2.ngtcp2_ccerr_set_liberr(
        pointerof(@ccerr),
        liberr,
        @reason_buffer.try(&.to_unsafe) || Pointer(UInt8).null,
        @reason_buffer.try(&.size) || 0_u64
      )
      self
    end

    # Configures this object with a TLS alert value (*tls_alert*) and optional *reason* phrase.
    #
    # Returns `self` for method chaining.
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new
    # ccerr.set_tls_alert(Ngtcp2::TLSAlert::HANDSHAKE_FAILURE, "Handshake failed")
    # ```
    def set_tls_alert(tls_alert : UInt8, reason : String? = nil)
      set_reason(reason)
      LibNgtcp2.ngtcp2_ccerr_set_tls_alert(
        pointerof(@ccerr),
        tls_alert,
        @reason_buffer.try(&.to_unsafe) || Pointer(UInt8).null,
        @reason_buffer.try(&.size) || 0_u64
      )
      self
    end

    # Configures this object with an application-level *error_code* and optional *reason* phrase.
    #
    # Returns `self` for method chaining.
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new
    # ccerr.set_application_error(0x0100_u64, "No error")
    # ```
    def set_application_error(error_code : UInt64, reason : String? = nil)
      set_reason(reason)
      LibNgtcp2.ngtcp2_ccerr_set_application_error(
        pointerof(@ccerr),
        error_code,
        @reason_buffer.try(&.to_unsafe) || Pointer(UInt8).null,
        @reason_buffer.try(&.size) || 0_u64
      )
      self
    end

    # :nodoc:
    # Returns the raw `LibNgtcp2::CcErr*` pointer for FFI integration.
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new
    # raw_ptr = ccerr.to_unsafe
    # ```
    def to_unsafe : Pointer(LibNgtcp2::CcErr)
      pointerof(@ccerr)
    end

    # Writes a human-readable summary of the close error to *io*.
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new.set_application_error(0_u64, "done")
    # puts ccerr
    # ```
    def to_s(io : IO)
      io << "ConnectionCloseError("
      io << "type=" << type
      io << ", error_code=" << error_code
      if r = reason
        io << ", reason=" << r.inspect
      end
      io << ")"
    end

    private def set_reason(reason : String?)
      if reason
        @reason_buffer = reason.to_slice
      else
        @reason_buffer = nil
      end
    end
  end
end
