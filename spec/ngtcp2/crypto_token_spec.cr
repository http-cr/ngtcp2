require "../spec_helper"
require "socket"

# Helper to create a test IP address
private def create_test_address : Socket::IPAddress
  Socket::IPAddress.new("127.0.0.1", 1234)
end

describe Ngtcp2::CryptoToken do
  describe ".generate_retry_token" do
    it "generates retry tokens" do
      secret = Bytes.new(32, &.to_u8)
      remote_addr = create_test_address
      retry_scid = Ngtcp2::ConnectionID.random(8)
      odcid = Ngtcp2::ConnectionID.random(8)
      timestamp = Time.utc.to_unix_ns.to_u64
      version = Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1

      # Generate token
      token = Ngtcp2::CryptoToken.generate_retry_token(
        secret: secret,
        version: version,
        remote_addr: remote_addr,
        retry_scid: retry_scid,
        odcid: odcid,
        timestamp: timestamp
      )

      token.should_not be_nil
      token.size.should be > 0
      token.size.should be <= Ngtcp2::LibCryptoOssl::CRYPTO_MAX_RETRY_TOKENLEN
    end
  end

  describe ".generate_retry_token2" do
    it "generates retry tokens (v2)" do
      secret = Bytes.new(32) { |i| (i * 2).to_u8 }
      remote_addr = create_test_address
      retry_scid = Ngtcp2::ConnectionID.random(8)
      odcid = Ngtcp2::ConnectionID.random(8)
      timestamp = Time.utc.to_unix_ns.to_u64
      version = Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1

      # Generate token
      token = Ngtcp2::CryptoToken.generate_retry_token2(
        secret: secret,
        version: version,
        remote_addr: remote_addr,
        retry_scid: retry_scid,
        odcid: odcid,
        timestamp: timestamp
      )

      token.should_not be_nil
      token.size.should be > 0
      token.size.should be <= Ngtcp2::LibCryptoOssl::CRYPTO_MAX_RETRY_TOKENLEN2
    end
  end

  describe ".generate_regular_token" do
    it "generates regular tokens" do
      secret = Bytes.new(32) { |i| (i + 100).to_u8 }
      remote_addr = create_test_address
      timestamp = Time.utc.to_unix_ns.to_u64

      # Generate token
      token = Ngtcp2::CryptoToken.generate_regular_token(
        secret: secret,
        remote_addr: remote_addr,
        timestamp: timestamp
      )

      token.should_not be_nil
      token.size.should be > 0
      token.size.should be <= Ngtcp2::LibCryptoOssl::CRYPTO_MAX_REGULAR_TOKENLEN
    end
  end

  describe ".generate_regular_token2" do
    it "generates regular tokens with custom data" do
      secret = Bytes.new(32) { |i| (i * 3).to_u8 }
      remote_addr = create_test_address
      custom_data = Bytes[1, 2, 3, 4, 5]
      timestamp = Time.utc.to_unix_ns.to_u64

      # Generate token with custom data
      token = Ngtcp2::CryptoToken.generate_regular_token2(
        secret: secret,
        remote_addr: remote_addr,
        data: custom_data,
        timestamp: timestamp
      )

      token.should_not be_nil
      token.size.should be > 0
      token.size.should be <= Ngtcp2::LibCryptoOssl::CRYPTO_MAX_REGULAR_TOKENLEN
    end

    it "handles empty custom data" do
      secret = Bytes.new(32) { |i| (i * 4).to_u8 }
      remote_addr = create_test_address
      empty_data = Bytes.empty
      timestamp = Time.utc.to_unix_ns.to_u64

      # Generate token with empty data
      token = Ngtcp2::CryptoToken.generate_regular_token2(
        secret: secret,
        remote_addr: remote_addr,
        data: empty_data,
        timestamp: timestamp
      )

      token.should_not be_nil
      token.size.should be > 0
    end
  end

  describe "token format constants" do
    it "exposes token size constants" do
      Ngtcp2::LibCryptoOssl::CRYPTO_TOKEN_RAND_DATALEN.should eq(16)
      Ngtcp2::LibCryptoOssl::CRYPTO_MAX_RETRY_TOKENLEN.should eq(62)
      Ngtcp2::LibCryptoOssl::CRYPTO_MAX_RETRY_TOKENLEN2.should eq(90)
      Ngtcp2::LibCryptoOssl::CRYPTO_MAX_REGULAR_TOKENLEN.should eq(70)
    end

    it "exposes crypto token magic enum" do
      Ngtcp2::LibCryptoOssl::CryptoTokenMagic::Retry.value.should eq(0xb6)
      Ngtcp2::LibCryptoOssl::CryptoTokenMagic::Retry2.value.should eq(0xb7)
      Ngtcp2::LibCryptoOssl::CryptoTokenMagic::Regular.value.should eq(0x36)
    end
  end
end
