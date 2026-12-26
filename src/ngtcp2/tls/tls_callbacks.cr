module Ngtcp2
  # :nodoc:
  #
  # Functions called by OpenSSL. They find the connection through the SSL
  # object, never through a pointer stored in the shared context, so that a
  # context outliving its `TLS` is harmless. An SSL object without a connection
  # belongs to somebody else who uses the context, and is treated as if these
  # functions were not there.
  module TLSCallbacks
    # The index of the `NativeRef` in the data of an SSL object. The first one is
    # free for all, and libngtcp2_crypto uses it.
    INDEX = LibOpenSSLExt.get_ex_new_index(LibOpenSSLExt::EX_INDEX_SSL, 0, nil, nil, nil, nil)

    def self.verify_certificate(ctx : LibCrypto::X509_STORE_CTX, arg : Void*) : LibC::Int
      ssl = LibOpenSSLExt.x509_store_ctx_get_ex_data(ctx, LibOpenSSLExt.get_ex_data_x509_store_ctx_idx).as(LibSSL::SSL)
      # The context can be shared with those who have no verifier.
      return LibCrypto.x509_verify_cert(ctx) unless verifier = verifier(ssl)

      accepted = false
      with_connection(ssl) do
        certificate = LibOpenSSLExt.x509_store_ctx_get0_cert(ctx)
        accepted = verifier.call(Certificate.from(certificate)) unless certificate.null?
      end
      LibOpenSSLExt.x509_store_ctx_set_error(ctx, accepted ? 0 : LibOpenSSLExt::V_ERR_CERT_REJECTED)
      accepted ? 1 : 0
    end

    private def self.verifier(ssl : LibSSL::SSL) : (Certificate -> Bool)?
      return unless ref = native_ref(ssl)
      owner = ref.value.owner
      owner.as(Connection).tls.as?(ClientTLS).try(&.verifier) unless owner.null?
    end

    # Takes no reference to *session*.
    def self.new_session(ssl : LibSSL::SSL, session : LibOpenSSLExt::Session*) : LibC::Int
      with_connection(ssl, &.receive_session(session))
      0
    end

    # Comes first, before OpenSSL looks at session tickets or names.
    def self.client_hello(ssl : LibSSL::SSL, alert : LibC::Int*, arg : Void*) : LibC::Int
      return LibOpenSSLExt::CLIENT_HELLO_SUCCESS unless native_ref(ssl)
      # `select_alpn` is not called if the client offers no protocols.
      unless extension(ssl, LibOpenSSLExt::TLSEXT_TYPE_ALPN)
        alert.value = LibOpenSSLExt::AD_NO_APPLICATION_PROTOCOL
        return LibOpenSSLExt::CLIENT_HELLO_ERROR
      end

      alert.value = LibOpenSSLExt::AD_INTERNAL_ERROR
      failed = with_connection(ssl) do |connection|
        connection.fail_without_transport_params unless extension(ssl, LibOpenSSLExt::TLSEXT_TYPE_QUIC_TRANSPORT_PARAMETERS)
        name = extension(ssl, LibOpenSSLExt::TLSEXT_TYPE_SERVER_NAME).try { |data| ServerTLS.requested_name(data) }
        connection.choose_host(ssl, name)
      end
      failed ? LibOpenSSLExt::CLIENT_HELLO_ERROR : LibOpenSSLExt::CLIENT_HELLO_SUCCESS
    end

    private def self.extension(ssl : LibSSL::SSL, type : Int) : Bytes?
      return unless LibOpenSSLExt.client_hello_get0_ext(ssl, type, out data, out size) == 1
      size == 0 ? Bytes.empty : Bytes.new(data, size, read_only: true)
    end

    # *arg* is what the standard library's callback, which this one replaces, would
    # get: the protocols set with `OpenSSL::SSL::Context#alpn_protocol=`.
    def self.select_alpn(ssl : LibSSL::SSL, out_ : UInt8**, outlen : UInt8*, in_ : UInt8*, inlen : LibC::Int, arg : Void*) : LibC::Int
      unless native_ref(ssl)
        return LibOpenSSLExt::TLSEXT_ERR_NOACK if arg.null?
        protocols = Box(Bytes).unbox(arg)
        selected = LibSSL.ssl_select_next_proto(out_, outlen, protocols, protocols.size, in_, inlen)
        return selected == LibSSL::OPENSSL_NPN_NEGOTIATED ? LibOpenSSLExt::TLSEXT_ERR_OK : LibOpenSSLExt::TLSEXT_ERR_NOACK
      end
      with_connection(ssl) do |connection|
        tls = connection.tls.as(ServerTLS)
        connection.restore_matched_host(ssl)
        tls.adopt_context(ssl)
        connection.check_resumed_client
        if match = tls.select_alpn(Bytes.new(in_, inlen))
          out_.value = in_ + match[0]
          outlen.value = match[1]
          return LibOpenSSLExt::TLSEXT_ERR_OK
        end
      end
      LibOpenSSLExt::TLSEXT_ERR_ALERT_FATAL
    end

    private def self.native_ref(ssl : LibSSL::SSL) : NativeRef*?
      ref = LibOpenSSLExt.get_ex_data(ssl, INDEX).as(NativeRef*)
      ref unless ref.null?
    end

    # Returns whether the block raised, or must not be called any more.
    private def self.with_connection(ssl : LibSSL::SSL, & : Connection ->) : Bool
      return true unless ref = native_ref(ssl)
      Connection.dispatch(ref.as(Void*)) { |connection| yield connection } != 0
    end
  end
end
