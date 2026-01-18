require "spec"
require "../spec_helper"

describe "Ngtcp2 crypto" do
  it "exposes ossl-specific error codes" do
    Ngtcp2::LibCryptoOssl::ERR_TLS_WANT_X509_LOOKUP.should eq(-10001)
    Ngtcp2::LibCryptoOssl::ERR_TLS_WANT_CLIENT_HELLO_CB.should eq(-10002)
  end
end
