require "../spec_helper"

describe Ngtcp2::Runtime do
  it "accepts the libraries in use" do
    Ngtcp2::Runtime.check
    Ngtcp2::Runtime.single_openssl?.should be_true
  end

  it "rejects old versions of OpenSSL" do
    expect_raises(Ngtcp2::IncompatibleLibraryError, "OpenSSL 3.5.0 or later is required, found 3.0.13") do
      Ngtcp2::Runtime.check_openssl_version(0x300000d0_u64)
    end
    Ngtcp2::Runtime.check_openssl_version(0x30500000_u64)
  end

  it "rejects two copies of OpenSSL" do
    Ngtcp2::Runtime.same_method?(LibSSL.tls_method.as(Void*)).should be_true
    Ngtcp2::Runtime.same_method?(Pointer(Void).new(16_u64)).should be_false
  end
end
