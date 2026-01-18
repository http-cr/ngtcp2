module Ngtcp2
  # Wrapper for ngtcp2_ccerr
  #
  # Connection close error information used when closing a QUIC connection.
  # This includes the error type, error code, optional frame type, and reason phrase.
  class ConnectionCloseError
    @ccerr : LibNgtcp2::CcErr
    @reason_buffer : Bytes?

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

    # Get the error type
    def type : LibNgtcp2::CcErrType
      @ccerr.type
    end

    # Get the error code
    def error_code : UInt64
      @ccerr.error_code
    end

    # Get the frame type (if applicable)
    def frame_type : UInt64
      @ccerr.frame_type
    end

    # Get the reason phrase
    def reason : String?
      return nil if @ccerr.reason.null? || @ccerr.reasonlen == 0
      String.new(@ccerr.reason, @ccerr.reasonlen)
    end

    # Set a transport error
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

    # Set a library error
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

    # Set a TLS alert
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

    # Set an application error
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

    # Returns the raw ccerr pointer for FFI integration
    def to_unsafe : Pointer(LibNgtcp2::CcErr)
      pointerof(@ccerr)
    end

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
