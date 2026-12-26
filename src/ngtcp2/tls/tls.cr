require "uri/punycode"

module Ngtcp2
  # Common base of `ClientTLS` and `ServerTLS`: an OpenSSL context prepared for
  # QUIC, which any number of connections, in any threads, can share.
  #
  # What QUIC needs, like the application protocols and TLS 1.3, is set for each
  # connection and not in the context. So the same context can be used by several
  # `TLS` objects, and for TLS over TCP, with other protocols, at the same time.
  # Only its settings must not be changed while connections use it.
  abstract class TLS
    # The context.
    getter context : OpenSSL::SSL::Context

    # The application protocols, in order of preference.
    getter alpn : Array(String)

    protected def initialize(@context : OpenSSL::SSL::Context, alpn : Enumerable(String))
      @alpn = alpn.to_a
      raise ArgumentError.new("QUIC requires an application protocol (ALPN)") if @alpn.empty?
      @alpn.each do |protocol|
        unless 1 <= protocol.bytesize <= 255
          raise ArgumentError.new("Invalid application protocol: #{protocol.inspect}")
        end
      end
    end

    # QUIC has no use for older versions, but others who use the context may.
    protected def require_tls13(ssl : LibSSL::SSL) : Nil
      unless LibSSL.ssl_ctrl(ssl, LibOpenSSLExt::CTRL_SET_MIN_PROTO_VERSION, LibOpenSSLExt::TLS1_3_VERSION, nil) == 1
        TLS.openssl_error("Requiring TLS 1.3 failed")
      end
    end

    # Returns the DNS name *name* in the form that certificates and SNI use, or nil
    # if it is not one.
    protected def self.normalize?(name : String) : String?
      # Punycode keeps upper case, which would make it another name.
      ascii = URI::Punycode.to_ascii(name.downcase.unicode_normalize.rchop('.'))
      return if ascii.empty? || ascii.bytesize > 253
      ascii if ascii.each_char.all? { |char| char.ascii_alphanumeric? || char.in?('-', '.', '_') }
    end

    # Hashes the authorities and verification settings of *context*. What OpenSSL
    # looks up later in a directory of certificates cannot be part of it.
    protected def self.trust_digest(context : OpenSSL::SSL::Context, *, include_verify_mode : Bool = false) : Bytes
      fingerprints = [] of Bytes
      store = LibSSL.ssl_ctx_get_cert_store(context)
      unless store.null?
        certificates = LibOpenSSLExt.x509_store_get1_all_certs(store).as(LibOpenSSLExt::Stack*)
        TLS.openssl_error("Reading the certificate authorities failed") if certificates.null?
        until (certificate = LibOpenSSLExt.sk_pop(certificates).as(LibCrypto::X509)).null?
          fingerprints << Certificate.from(certificate).fingerprint
          LibCrypto.x509_free(certificate)
        end
        LibCrypto.sk_free(certificates)
      end

      param = LibOpenSSLExt.ctx_get0_param(context)
      digest = Digest::SHA256.new
      digest << "#{LibSSL.ssl_ctx_get_verify_mode(context).value} " if include_verify_mode
      digest << "#{LibOpenSSLExt.x509_verify_param_get_flags(param)} #{LibOpenSSLExt.x509_verify_param_get_depth(param)}"
      fingerprints.sort!.each { |fingerprint| digest << fingerprint }
      digest.final
    end

    # Raises for the reasons OpenSSL left in the error queue of this thread.
    protected def self.openssl_error(message : String) : NoReturn
      detail = LibOpenSSLExt.err_reason_error_string(LibOpenSSLExt.err_peek_last_error)
      LibOpenSSLExt.err_clear_error
      message += ": #{String.new(detail)}" unless detail.null?
      raise Error.new(message)
    end
  end
end
