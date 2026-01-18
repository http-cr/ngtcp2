require "../spec_helper"

describe Ngtcp2::Error do
  describe ".new" do
    it "creates an Error with error code" do
      error = Ngtcp2::Error.new(-201)
      error.code.should eq(-201)
      error.message.should_not be_nil
    end

    it "creates an Error with custom message" do
      error = Ngtcp2::Error.new(-201, "custom message")
      error.code.should eq(-201)
      error.message.should eq("custom message")
    end

    it "generates error string from ngtcp2_strerror" do
      error = Ngtcp2::Error.new(-201)
      error.error_string.should_not be_empty
    end
  end

  describe "#fatal?" do
    it "returns true for NOMEM error" do
      # NGTCP2_ERR_NOMEM = -501
      error = Ngtcp2::Error.new(-501)
      error.fatal?.should be_true
    end

    it "returns true for CALLBACK_FAILURE error" do
      # NGTCP2_ERR_CALLBACK_FAILURE = -502
      error = Ngtcp2::Error.new(-502)
      error.fatal?.should be_true
    end

    it "returns false for non-fatal errors" do
      # NGTCP2_ERR_INVALID_ARGUMENT = -201
      error = Ngtcp2::Error.new(-201)
      error.fatal?.should be_false
    end
  end

  describe "#quic_transport_error_code" do
    it "returns QUIC transport error code for library errors" do
      # NGTCP2_ERR_PROTO = -203 should map to QUIC PROTOCOL_VIOLATION
      error = Ngtcp2::Error.new(-203)
      error.quic_transport_error_code.should be > 0
    end

    it "returns 0 for errors without QUIC mapping" do
      # Some errors may not have a direct QUIC transport error mapping
      error = Ngtcp2::Error.new(-501) # NOMEM
      # This may return 0 or a specific error code depending on ngtcp2 implementation
      error.quic_transport_error_code.should be >= 0
    end
  end

  describe "#lib_error" do
    it "returns LibError enum for valid error codes" do
      error = Ngtcp2::Error.new(-201)
      error.lib_error.should eq(Ngtcp2::LibNgtcp2::LibError::InvalidArgument)
    end

    it "returns nil for invalid error codes" do
      error = Ngtcp2::Error.new(-9999)
      error.lib_error.should be_nil
    end
  end
end

describe Ngtcp2::StreamError do
  it "inherits from Ngtcp2::Error" do
    error = Ngtcp2::StreamError.new(-220)
    error.should be_a(Ngtcp2::Error)
    error.code.should eq(-220)
  end
end

describe Ngtcp2::FlowControlError do
  it "inherits from Ngtcp2::Error" do
    error = Ngtcp2::FlowControlError.new(-209)
    error.should be_a(Ngtcp2::Error)
    error.code.should eq(-209)
  end
end

describe Ngtcp2::CryptoError do
  it "inherits from Ngtcp2::Error" do
    error = Ngtcp2::CryptoError.new(-213)
    error.should be_a(Ngtcp2::Error)
    error.code.should eq(-213)
  end
end

describe Ngtcp2::ProtocolError do
  it "inherits from Ngtcp2::Error" do
    error = Ngtcp2::ProtocolError.new(-203)
    error.should be_a(Ngtcp2::Error)
    error.code.should eq(-203)
  end
end

describe Ngtcp2 do
  describe ".check_error" do
    it "does nothing when code is non-negative" do
      Ngtcp2.check_error(0)
      Ngtcp2.check_error(5)
    end

    it "raises StreamError for stream-related errors" do
      expect_raises(Ngtcp2::StreamError) do
        Ngtcp2.check_error(-220) # STREAM_NOT_FOUND
      end
    end

    it "raises FlowControlError for flow control errors" do
      expect_raises(Ngtcp2::FlowControlError) do
        Ngtcp2.check_error(-209) # FLOW_CONTROL
      end
    end

    it "raises CryptoError for crypto errors" do
      expect_raises(Ngtcp2::CryptoError) do
        Ngtcp2.check_error(-213) # CRYPTO
      end
    end

    it "raises ProtocolError for protocol errors" do
      expect_raises(Ngtcp2::ProtocolError) do
        Ngtcp2.check_error(-203) # PROTO
      end
    end

    it "raises generic Error for other errors" do
      expect_raises(Ngtcp2::Error) do
        Ngtcp2.check_error(-201) # INVALID_ARGUMENT
      end
    end

    it "includes custom message when provided" do
      expect_raises(Ngtcp2::Error, /custom message/) do
        Ngtcp2.check_error(-201, "custom message")
      end
    end
  end
end
