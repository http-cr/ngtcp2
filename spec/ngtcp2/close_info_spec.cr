require "../spec_helper"

describe Ngtcp2::CloseInfo do
  it "describes errors" do
    info = Ngtcp2::CloseInfo.transport(0x128)
    info.tls_alert.should eq 40
    info.transport_error.should eq Ngtcp2::TransportErrorCode::CryptoError
    info.to_s.should eq "Transport error 0x128 (CryptoError)"
    Ngtcp2::CloseInfo.transport(0x200).transport_error.should be_nil
    application = Ngtcp2::CloseInfo.application(0x100, "bye")
    {application.tls_alert, application.transport_error, application.to_s}.should eq({nil, nil, "Application error 0x100: bye"})
    expect_raises(ArgumentError) { Ngtcp2::CloseInfo.application(1_u64 << 62) }
    Ngtcp2::CloseInfo.new(Ngtcp2::CloseType::Transport, 0_u64, Bytes[0xff]).reason_string.should eq "\u{fffd}"
  end

  it "knows what to tell the peer about every error" do
    {
      -209 => 0x3, # flow control
      -212 => 0x6,
      -217 => 0x7,
      -203 => 0xa,
      -503 => 0x1,
    }.each do |code, expected|
      Ngtcp2::CloseInfo.for(Ngtcp2::LibraryError.for(code)).should_not(be_nil).error_code.should eq expected
    end
    Ngtcp2::CloseInfo.for(Ngtcp2::CryptoError.new(42)).should_not(be_nil).error_code.should eq 0x12a
    Ngtcp2::CloseInfo.for(Exception.new("secret")).should eq Ngtcp2::CloseInfo.transport(:internal_error)
  end

  it "says nothing when nothing must be said" do
    {
      -224 => Ngtcp2::DrainingError,
      -223 => Ngtcp2::ClosingError,
      -232 => Ngtcp2::DropConnectionError,
      -231 => Ngtcp2::RetryRequiredError,
      -238 => Ngtcp2::IdleTimeoutError,
      -222 => Ngtcp2::VersionNegotiationError,
    }.each do |code, type|
      error = Ngtcp2::LibraryError.for(code)
      error.class.should eq type
      error.code.value.should eq code
      Ngtcp2::CloseInfo.for(error).should be_nil
    end
  end
end
