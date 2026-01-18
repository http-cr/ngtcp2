require "../spec_helper"

describe Ngtcp2::ConnectionCloseError do
  describe ".new" do
    it "creates ConnectionCloseError with default values" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.should_not be_nil
      ccerr.type.should eq(Ngtcp2::LibNgtcp2::CcErrType::Transport)
      ccerr.error_code.should eq(0)
      ccerr.frame_type.should eq(0)
      ccerr.reason.should be_nil
    end

    it "initializes with ngtcp2_ccerr_default" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      # Default type should be Transport with error code 0
      ccerr.type.should eq(Ngtcp2::LibNgtcp2::CcErrType::Transport)
      ccerr.error_code.should eq(0)
    end
  end

  describe "#type" do
    it "returns the error type" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.type.should be_a(Ngtcp2::LibNgtcp2::CcErrType)
    end
  end

  describe "#error_code" do
    it "returns the error code" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_transport_error(0x0A_u64)
      ccerr.error_code.should eq(0x0A)
    end
  end

  describe "#frame_type" do
    it "returns the frame type" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.frame_type.should be >= 0
    end
  end

  describe "#reason" do
    it "returns nil when no reason is set" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.reason.should be_nil
    end

    it "returns the reason string when set" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_transport_error(0x0A_u64, "test reason")
      ccerr.reason.should eq("test reason")
    end
  end

  describe "#set_transport_error" do
    it "sets a transport error" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_transport_error(0x0A_u64)
      ccerr.type.should eq(Ngtcp2::LibNgtcp2::CcErrType::Transport)
      ccerr.error_code.should eq(0x0A)
    end

    it "sets a transport error with reason" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_transport_error(0x0A_u64, "protocol violation")
      ccerr.type.should eq(Ngtcp2::LibNgtcp2::CcErrType::Transport)
      ccerr.error_code.should eq(0x0A)
      ccerr.reason.should eq("protocol violation")
    end

    it "returns self for chaining" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      result = ccerr.set_transport_error(0x01_u64)
      result.should be(ccerr)
    end

    it "can set QUIC error codes" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      # PROTOCOL_VIOLATION = 0x0A
      ccerr.set_transport_error(Ngtcp2::LibNgtcp2::QuicError::ProtocolViolation.value, "invalid frame")
      ccerr.error_code.should eq(0x0A)
      ccerr.reason.should eq("invalid frame")
    end
  end

  describe "#set_liberr" do
    it "sets a library error" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_liberr(-203) # NGTCP2_ERR_PROTO
      ccerr.should_not be_nil
    end

    it "sets a library error with reason" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_liberr(-203, "protocol error occurred")
      ccerr.reason.should eq("protocol error occurred")
    end

    it "returns self for chaining" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      result = ccerr.set_liberr(-203)
      result.should be(ccerr)
    end
  end

  describe "#set_tls_alert" do
    it "sets a TLS alert" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_tls_alert(80_u8) # internal_error
      ccerr.type.should eq(Ngtcp2::LibNgtcp2::CcErrType::Transport)
      # TLS alerts are mapped to QUIC crypto errors (0x100 + alert)
      ccerr.error_code.should eq(0x100_u64 + 80)
    end

    it "sets a TLS alert with reason" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_tls_alert(80_u8, "internal TLS error")
      ccerr.reason.should eq("internal TLS error")
    end

    it "returns self for chaining" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      result = ccerr.set_tls_alert(80_u8)
      result.should be(ccerr)
    end
  end

  describe "#set_application_error" do
    it "sets an application error" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_application_error(0x1234_u64)
      ccerr.type.should eq(Ngtcp2::LibNgtcp2::CcErrType::Application)
      ccerr.error_code.should eq(0x1234)
    end

    it "sets an application error with reason" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_application_error(0x1234_u64, "application-level error")
      ccerr.type.should eq(Ngtcp2::LibNgtcp2::CcErrType::Application)
      ccerr.error_code.should eq(0x1234)
      ccerr.reason.should eq("application-level error")
    end

    it "returns self for chaining" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      result = ccerr.set_application_error(0x1234_u64)
      result.should be(ccerr)
    end
  end

  describe "#to_unsafe" do
    it "returns a valid pointer for FFI calls" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ptr = ccerr.to_unsafe

      ptr.should_not be_nil
      ptr.null?.should be_false
    end

    it "pointer reflects changes made through setters" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_transport_error(0x0A_u64, "test")

      ptr = ccerr.to_unsafe
      ptr.value.type.should eq(Ngtcp2::LibNgtcp2::CcErrType::Transport)
      ptr.value.error_code.should eq(0x0A)
    end
  end

  describe "#to_s" do
    it "provides a readable string representation" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_transport_error(0x0A_u64, "protocol violation")

      str = ccerr.to_s
      str.should contain("ConnectionCloseError")
      str.should contain("type=")
      str.should contain("error_code=")
      str.should contain("reason=")
    end

    it "handles nil reason correctly" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_transport_error(0x01_u64)

      str = ccerr.to_s
      str.should contain("ConnectionCloseError")
      str.should_not contain("reason=")
    end
  end

  describe "method chaining" do
    it "supports builder pattern" do
      ccerr = Ngtcp2::ConnectionCloseError.new
        .set_transport_error(0x0A_u64, "protocol violation")

      ccerr.type.should eq(Ngtcp2::LibNgtcp2::CcErrType::Transport)
      ccerr.error_code.should eq(0x0A)
      ccerr.reason.should eq("protocol violation")
    end
  end

  describe "reason buffer management" do
    it "updates reason when changed" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_transport_error(0x01_u64, "first reason")
      ccerr.reason.should eq("first reason")

      ccerr.set_transport_error(0x02_u64, "second reason")
      ccerr.reason.should eq("second reason")
    end

    it "clears reason when set to nil" do
      ccerr = Ngtcp2::ConnectionCloseError.new
      ccerr.set_transport_error(0x01_u64, "some reason")
      ccerr.reason.should eq("some reason")

      ccerr.set_transport_error(0x02_u64, nil)
      ccerr.reason.should be_nil
    end
  end
end
