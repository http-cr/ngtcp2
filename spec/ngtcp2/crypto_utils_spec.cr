require "../spec_helper"
require "openssl"

# Helper to create a test SSL context
private def create_test_ssl_ctx : LibSSL::SSLContext
  ctx = LibSSL.ssl_ctx_new(LibSSL.tls_method)
  raise "Failed to create SSL_CTX" if ctx.null?
  ctx
end

describe Ngtcp2::CryptoUtils do
  describe "HKDF functions" do
    it "hkdf_extract derives pseudorandom key" do
      # Get SHA256 message digest for HKDF (using Crystal's OpenSSL bindings)
      md_ptr = LibCrypto.evp_sha256
      md = Ngtcp2::LibNgtcp2::CryptoMd.new
      Ngtcp2::LibCryptoOssl.ngtcp2_crypto_md_init(pointerof(md), md_ptr.as(Pointer(Void)))

      secret = Bytes.new(32, &.to_u8)
      salt = Bytes.new(32) { |i| (i * 2).to_u8 }

      prk = Ngtcp2::CryptoUtils.hkdf_extract(pointerof(md), secret, salt)

      prk.should_not be_nil
      prk.size.should eq(32) # SHA256 output size
    end

    it "hkdf_expand derives output keying material" do
      md_ptr = LibCrypto.evp_sha256
      md = Ngtcp2::LibNgtcp2::CryptoMd.new
      Ngtcp2::LibCryptoOssl.ngtcp2_crypto_md_init(pointerof(md), md_ptr.as(Pointer(Void)))

      prk = Bytes.new(32, &.to_u8)
      info = "test info".to_slice

      okm = Ngtcp2::CryptoUtils.hkdf_expand(pointerof(md), prk, info, 48)

      okm.should_not be_nil
      okm.size.should eq(48)
    end

    it "hkdf performs full key derivation" do
      md_ptr = LibCrypto.evp_sha256
      md = Ngtcp2::LibNgtcp2::CryptoMd.new
      Ngtcp2::LibCryptoOssl.ngtcp2_crypto_md_init(pointerof(md), md_ptr.as(Pointer(Void)))

      secret = Bytes.new(32, &.to_u8)
      salt = Bytes.new(32) { |i| (i * 2).to_u8 }
      info = "test info".to_slice

      key = Ngtcp2::CryptoUtils.hkdf(pointerof(md), secret, salt, info, 48)

      key.should_not be_nil
      key.size.should eq(48)
    end
  end

  describe "Crypto context functions" do
    it "ctx_tls can be called with TLS handle" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      crypto_ctx = Ngtcp2::LibNgtcp2::CryptoCtx.new
      # This function returns NULL if SSL session isn't configured for QUIC
      # We're just testing that the FFI binding works and doesn't crash
      ctx_ptr = Ngtcp2::LibCryptoOssl.ngtcp2_crypto_ctx_tls(pointerof(crypto_ctx), ssl.to_unsafe)

      # Verify the function returns a pointer (may be null for unconfigured sessions)
      ctx_ptr.should be_a(Pointer(Ngtcp2::LibNgtcp2::CryptoCtx))

      ssl.destroy
      LibSSL.ssl_ctx_free(ssl_ctx)
    end

    it "ctx_tls_early can be called with TLS handle" do
      ssl_ctx = create_test_ssl_ctx
      ssl = Ngtcp2::SSL.client(ssl_ctx)

      crypto_ctx = Ngtcp2::LibNgtcp2::CryptoCtx.new
      # This function returns NULL if SSL session isn't configured for QUIC
      # We're just testing that the FFI binding works and doesn't crash
      ctx_ptr = Ngtcp2::LibCryptoOssl.ngtcp2_crypto_ctx_tls_early(pointerof(crypto_ctx), ssl.to_unsafe)

      # Verify the function returns a pointer (may be null for unconfigured sessions)
      ctx_ptr.should be_a(Pointer(Ngtcp2::LibNgtcp2::CryptoCtx))

      ssl.destroy
      LibSSL.ssl_ctx_free(ssl_ctx)
    end
  end

  describe "Packet utilities" do
    it "write_connection_close generates CONNECTION_CLOSE packet" do
      dest = Bytes.new(1500)
      version = Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1
      dcid = Ngtcp2::ConnectionID.random(8)
      scid = Ngtcp2::ConnectionID.random(8)
      error_code = 0x0_u64 # NO_ERROR
      reason = "test close"

      written = Ngtcp2::CryptoUtils.write_connection_close(
        dest,
        version,
        dcid,
        scid,
        error_code,
        reason
      )

      written.should_not be_nil
      if w = written
        w.should be > 0
        w.should be <= dest.size
      end
    end

    it "write_retry generates Retry packet" do
      dest = Bytes.new(1500)
      version = Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1
      dcid = Ngtcp2::ConnectionID.random(8)
      scid = Ngtcp2::ConnectionID.random(8)
      odcid = Ngtcp2::ConnectionID.random(8)
      token = Random::Secure.random_bytes(32)

      written = Ngtcp2::CryptoUtils.write_retry(
        dest,
        version,
        dcid,
        scid,
        odcid,
        token
      )

      written.should_not be_nil
      if w = written
        w.should be > 0
        w.should be <= dest.size
      end
    end
  end
end
