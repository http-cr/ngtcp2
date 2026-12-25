require "../spec_helper"

describe Ngtcp2::TokenSecret do
  secret = Ngtcp2::TokenSecret.new(("0123456789abcdef" * 2).to_slice)
  client = Socket::IPAddress.new("192.0.2.1", 5000)
  now = Time.utc(2026, 1, 1)

  it "needs enough entropy, and keeps it to itself" do
    expect_raises(ArgumentError, "Secret too short") { Ngtcp2::TokenSecret.new(Bytes.new(15)) }
    secret.inspect.should eq "#<Ngtcp2::TokenSecret>"
  end

  it "is a copy" do
    bytes = Bytes.new(16, 1)
    copy = Ngtcp2::TokenSecret.new(bytes)
    id = Ngtcp2::ConnectionID.random
    token = copy.stateless_reset_token(id)
    bytes.fill(2)
    copy.stateless_reset_token(id).should eq token
  end

  it "derives stateless reset tokens" do
    id = Ngtcp2::ConnectionID.new(Bytes[1, 2, 3])
    token = secret.stateless_reset_token(id)
    token.should eq secret.stateless_reset_token(id)
    token.bytes.to_set.size.should be > 4
    token.should_not eq secret.stateless_reset_token(Ngtcp2::ConnectionID.new(Bytes[1, 2, 4]))
    token.should_not eq Ngtcp2::TokenSecret.random.stateless_reset_token(id)
    expect_raises(ArgumentError) { secret.stateless_reset_token(Ngtcp2::ConnectionID::EMPTY) }
  end

  describe "Retry tokens" do
    scid, original = Ngtcp2::ConnectionID.random, Ngtcp2::ConnectionID.random(8)
    token = secret.retry_token(1_u32, client, scid, original, now: now)

    it "return the original connection ID" do
      secret.verify_retry_token(token, 1_u32, client, scid, now: now + 9.seconds).should eq original
      empty = secret.retry_token(1_u32, client, Ngtcp2::ConnectionID::EMPTY, original, now: now)
      secret.verify_retry_token(empty, 1_u32, client, Ngtcp2::ConnectionID::EMPTY, now: now).should eq original
      v6 = Socket::IPAddress.new("2001:db8::1", 5000)
      secret.verify_retry_token(secret.retry_token(1_u32, v6, scid, original), 1_u32, v6, scid).should eq original
      Ngtcp2::TokenSecret.type_of(token).should eq Ngtcp2::TokenType::Retry
    end

    it "are rejected in any other situation" do
      secret.verify_retry_token(token, 1_u32, client, scid, now: now + 11.seconds).should be_nil
      secret.verify_retry_token(token, 1_u32, client, scid, timeout: 1.second, now: now + 2.seconds).should be_nil
      secret.verify_retry_token(token, Ngtcp2::QUIC_V2, client, scid, now: now).should be_nil
      secret.verify_retry_token(token, 1_u32, Socket::IPAddress.new("192.0.2.1", 5001), scid, now: now).should be_nil
      secret.verify_retry_token(token, 1_u32, client, original, now: now).should be_nil
      secret.verify_retry_token(token[0, token.size - 1], 1_u32, client, scid, now: now).should be_nil
      secret.verify_retry_token(Bytes.empty, 1_u32, client, scid, now: now).should be_nil
      secret.verify_retry_token(secret.address_token(client, now: now), 1_u32, client, scid, now: now).should be_nil
      Ngtcp2::TokenSecret.random.verify_retry_token(token, 1_u32, client, scid, now: now).should be_nil
      # Nothing is left behind for other users of OpenSSL.
      Ngtcp2::LibOpenSSLExt.err_peek_error.should eq 0
    end
  end

  describe "address tokens" do
    # The buffer used to be too small for more than 29 bytes.
    {0, 1, 29, 30, 200, 256}.each do |size|
      it "carry #{size} bytes of data" do
        data = Random.new(size).random_bytes(size)
        token = secret.address_token(client, data, now: now)
        token.size.should eq 41 + size
        secret.verify_address_token(token, client, timeout: 1.hour, now: now + 1.minute).should eq data
        Ngtcp2::TokenSecret.type_of(token).should eq Ngtcp2::TokenType::NewToken
      end
    end

    it "carry at most 256 bytes" do
      expect_raises(ArgumentError, "Too much data") { secret.address_token(client, Bytes.new(257)) }
    end

    it "are rejected in any other situation, but for the port" do
      token = secret.address_token(client, now: now)
      verify = ->(bytes : Bytes, address : String, port : Int32, age : Time::Span) do
        secret.verify_address_token(bytes, Socket::IPAddress.new(address, port), timeout: 1.hour, now: now + age)
      end
      verify.call(token, "192.0.2.1", 1, 59.minutes).should eq Bytes.empty
      verify.call(token, "192.0.2.1", 1, 61.minutes).should be_nil
      verify.call(token, "192.0.2.2", 5000, 0.minutes).should be_nil
      verify.call(Bytes.empty, "192.0.2.1", 5000, 0.minutes).should be_nil
      verify.call(Bytes[0x36], "192.0.2.1", 5000, 0.minutes).should be_nil
      verify.call(token.dup.tap { |bytes| bytes[10] ^= 1 }, "192.0.2.1", 5000, 0.minutes).should be_nil
      Ngtcp2::TokenSecret.type_of(Bytes.empty).should eq Ngtcp2::TokenType::Unknown
      Ngtcp2::TokenSecret.type_of(Bytes[1]).should eq Ngtcp2::TokenType::Unknown
    end
  end
end
