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

    # Returns the store OpenSSL uses for certificate verification on *context*:
    # the dedicated verify store if set via `SSL_CTX_set1_verify_cert_store`,
    # otherwise the default certificate store.
    protected def self.verify_cert_store(context : LibSSL::SSLContext) : LibCrypto::X509_STORE
      store = Pointer(Void).null.as(LibCrypto::X509_STORE)
      if LibSSL.ssl_ctx_ctrl(context, LibOpenSSLExt::CTRL_GET_VERIFY_CERT_STORE, 0, pointerof(store).as(Void*)) != 0 && !store.null?
        return store
      end
      LibSSL.ssl_ctx_get_cert_store(context)
    end

    # Hashes the authorities, CRLs, and verification settings of *context*. What
    # OpenSSL looks up later in a directory of certificates cannot be part of it,
    # nor can changes to a custom verify callback (rotate ticket keys when a
    # callback policy tightens).
    protected def self.trust_digest(context : OpenSSL::SSL::Context, *, include_verify_mode : Bool = false) : Bytes
      fingerprints = [] of Bytes
      crl_fingerprints = [] of Bytes
      store = verify_cert_store(context.to_unsafe)
      store_param = Pointer(Void).null.as(LibCrypto::X509VerifyParam)
      unless store.null?
        certificates = LibOpenSSLExt.x509_store_get1_all_certs(store).as(LibOpenSSLExt::Stack*)
        TLS.openssl_error("Reading the certificate authorities failed") if certificates.null?
        begin
          until (certificate = LibOpenSSLExt.sk_pop(certificates).as(LibCrypto::X509)).null?
            begin
              fingerprints << Certificate.from(certificate).fingerprint
            ensure
              LibCrypto.x509_free(certificate)
            end
          end
        ensure
          until (leftover = LibOpenSSLExt.sk_pop(certificates).as(LibCrypto::X509)).null?
            LibCrypto.x509_free(leftover)
          end
          LibCrypto.sk_free(certificates)
        end

        objects = LibOpenSSLExt.x509_store_get1_objects(store).as(LibOpenSSLExt::Stack*)
        TLS.openssl_error("Reading the certificate store objects failed") if objects.null?
        begin
          until (object = LibOpenSSLExt.sk_pop(objects).as(LibOpenSSLExt::X509Object*)).null?
            begin
              crl = LibOpenSSLExt.x509_object_get0_crl(object)
              unless crl.null?
                size = LibOpenSSLExt.i2d_x509_crl(crl, nil)
                TLS.openssl_error("Encoding a CRL failed") if size < 0
                der = Bytes.new(size)
                pointer = der.to_unsafe
                TLS.openssl_error("Encoding a CRL failed") if LibOpenSSLExt.i2d_x509_crl(crl, pointerof(pointer)) < 0
                crl_fingerprints << Digest::SHA256.digest(der)
              end
            ensure
              LibOpenSSLExt.x509_object_free(object)
            end
          end
        ensure
          until (leftover = LibOpenSSLExt.sk_pop(objects).as(LibOpenSSLExt::X509Object*)).null?
            LibOpenSSLExt.x509_object_free(leftover)
          end
          LibCrypto.sk_free(objects)
        end
        store_param = LibOpenSSLExt.x509_store_get0_param(store)
      end

      param = LibOpenSSLExt.ctx_get0_param(context)
      digest = Digest::SHA256.new
      digest << "#{LibSSL.ssl_ctx_get_verify_mode(context).value} " if include_verify_mode
      digest << "#{LibOpenSSLExt.ctx_get_security_level(context)} "
      hash_verify_param(digest, param)
      digest << "|"
      hash_verify_param(digest, store_param) unless store_param.null?
      digest << "\0"
      fingerprints.sort!.each { |fingerprint| digest << fingerprint }
      digest << "\0"
      crl_fingerprints.sort!.each { |fingerprint| digest << fingerprint }
      digest.final
    end

    private def self.hash_verify_param(digest : Digest::SHA256, param : LibCrypto::X509VerifyParam) : Nil
      flags = LibOpenSSLExt.x509_verify_param_get_flags(param)
      depth = LibOpenSSLExt.x509_verify_param_get_depth(param)
      purpose = LibOpenSSLExt.x509_verify_param_get_purpose(param)
      auth_level = LibOpenSSLExt.x509_verify_param_get_auth_level(param)
      digest << "#{flags} #{depth} #{purpose} #{auth_level}"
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
