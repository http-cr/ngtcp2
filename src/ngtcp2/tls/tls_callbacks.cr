module Ngtcp2
  # :nodoc:
  #
  # Functions called by OpenSSL. They find the connection through the SSL
  # object, never through a pointer stored in the shared context, so that a
  # context outliving its `TLS`, or used elsewhere, is harmless.
  module TLSCallbacks
    def self.verify_certificate(ctx : LibCrypto::X509_STORE_CTX, arg : Void*) : LibC::Int
      ssl = LibOpenSSLExt.x509_store_ctx_get_ex_data(ctx, LibOpenSSLExt.get_ex_data_x509_store_ctx_idx)
      accepted = false
      with_connection(ssl.as(LibSSL::SSL)) do |connection|
        certificate = LibOpenSSLExt.x509_store_ctx_get0_cert(ctx)
        verifier = connection.tls.as(ClientTLS).verifier
        accepted = verifier.call(Certificate.from(certificate)) if verifier && !certificate.null?
      end
      LibOpenSSLExt.x509_store_ctx_set_error(ctx, accepted ? 0 : LibOpenSSLExt::V_ERR_CERT_REJECTED)
      accepted ? 1 : 0
    end

    # Takes no reference to *session*.
    def self.new_session(ssl : LibSSL::SSL, session : LibOpenSSLExt::Session*) : LibC::Int
      with_connection(ssl, &.receive_session(session))
      0
    end

    # `select_alpn` is not called if the client offers no protocols.
    def self.client_hello(ssl : LibSSL::SSL, alert : LibC::Int*, arg : Void*) : LibC::Int
      if LibOpenSSLExt.client_hello_get0_ext(ssl, LibOpenSSLExt::TLSEXT_TYPE_ALPN, out _, out _) == 1
        LibOpenSSLExt::CLIENT_HELLO_SUCCESS
      else
        alert.value = LibOpenSSLExt::AD_NO_APPLICATION_PROTOCOL
        LibOpenSSLExt::CLIENT_HELLO_ERROR
      end
    end

    def self.select_alpn(ssl : LibSSL::SSL, out_ : UInt8**, outlen : UInt8*, in_ : UInt8*, inlen : LibC::Int, arg : Void*) : LibC::Int
      with_connection(ssl) do |connection|
        if match = connection.tls.as(ServerTLS).select_alpn(Bytes.new(in_, inlen))
          out_.value = in_ + match[0]
          outlen.value = match[1]
          return LibOpenSSLExt::TLSEXT_ERR_OK
        end
      end
      LibOpenSSLExt::TLSEXT_ERR_ALERT_FATAL
    end

    private def self.with_connection(ssl : LibSSL::SSL, & : Connection ->) : Nil
      ref = LibOpenSSLExt.get_ex_data(ssl, 0).as(NativeRef*)
      return if ref.null?
      Connection.dispatch(ref.as(Void*)) { |connection| yield connection }
    end
  end
end
