require "digest/sha256"

module Ngtcp2
  # A peer's certificate. See `Connection#peer_certificate` and the verifier of
  # `ClientTLS`.
  class Certificate
    # The DER encoding.
    getter der : Bytes

    # Raises `ArgumentError` unless *der* is a certificate.
    def initialize(der : Bytes)
      @der = der.dup
      with_x509 { }
    end

    # :nodoc:
    #
    # Copies the certificate; the caller keeps its reference to *x509*.
    def self.from(x509 : LibCrypto::X509) : self
      size = LibOpenSSLExt.i2d_x509(x509, nil)
      raise Error.new("Encoding a certificate failed") if size < 0
      der = Bytes.new(size)
      pointer = der.to_unsafe
      LibOpenSSLExt.i2d_x509(x509, pointerof(pointer))
      new(der)
    end

    # The SHA-256 hash of the DER encoding, as used by
    # `serverCertificateHashes` in WebTransport.
    def fingerprint : Bytes
      Digest::SHA256.digest(@der)
    end

    # The start of the validity period.
    def not_before : Time
      with_x509 { |x509| time(LibOpenSSLExt.x509_get0_not_before(x509)) }
    end

    # The end of the validity period.
    def not_after : Time
      with_x509 { |x509| time(LibOpenSSLExt.x509_get0_not_after(x509)) }
    end

    # The type of the public key as OpenSSL names it, such as `"EC"`, `"RSA"` or
    # `"ED25519"`. Nil if OpenSSL does not support it.
    def public_key_algorithm : String?
      with_x509 do |x509|
        key = LibOpenSSLExt.x509_get0_pubkey(x509)
        next if key.null?
        name = LibOpenSSLExt.pkey_get0_type_name(key)
        String.new(name) unless name.null?
      end
    end

    # The group of an elliptic curve public key as OpenSSL names it, such as
    # `"prime256v1"`. Nil for other keys.
    def public_key_group : String?
      with_x509 do |x509|
        key = LibOpenSSLExt.x509_get0_pubkey(x509)
        next if key.null?
        buffer = uninitialized UInt8[80]
        next unless LibOpenSSLExt.pkey_get_group_name(key, buffer, buffer.size, out size) == 1
        String.new(buffer.to_slice[0, size])
      end
    end

    def_equals_and_hash @der

    private def with_x509(&)
      pointer = @der.to_unsafe
      x509 = LibOpenSSLExt.d2i_x509(nil, pointerof(pointer), @der.size)
      begin
        if x509.null? || pointer != @der.to_unsafe + @der.size
          raise ArgumentError.new("Not a DER encoded certificate")
        end
        yield x509
      ensure
        LibCrypto.x509_free(x509) unless x509.null?
        LibOpenSSLExt.err_clear_error
      end
    end

    private def time(asn1 : LibOpenSSLExt::ASN1Time*) : Time
      unless LibOpenSSLExt.asn1_time_to_tm(asn1, out tm) == 1
        raise Error.new("Invalid time in certificate")
      end
      Time.utc(tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)
    end
  end
end
