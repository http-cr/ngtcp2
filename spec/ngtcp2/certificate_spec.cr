require "../spec_helper"

describe Ngtcp2::Certificate do
  certificate = Ngtcp2::Certificate.new(Fixtures.der("server"))

  it "describes the certificate" do
    certificate.fingerprint.should eq Digest::SHA256.digest(Fixtures.der("server"))
    certificate.public_key_algorithm.should eq "EC"
    certificate.public_key_group.should eq "prime256v1"
    (certificate.not_after - certificate.not_before).should eq 36_500.days
    certificate.not_before.should be < Time.utc
    certificate.should eq Ngtcp2::Certificate.new(Fixtures.der("server"))
    certificate.should_not eq Ngtcp2::Certificate.new(Fixtures.der("client"))
  end

  it "rejects anything else" do
    der = Fixtures.der("server")
    expect_raises(ArgumentError) { Ngtcp2::Certificate.new(Bytes.empty) }
    expect_raises(ArgumentError) { Ngtcp2::Certificate.new(der[0, der.size - 1]) }
    expect_raises(ArgumentError) { Ngtcp2::Certificate.new(der + Bytes[0]) }
    Ngtcp2::LibOpenSSLExt.err_peek_error.should eq 0
  end
end
