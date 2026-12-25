require "digest/sha256"
require "./tls"

module Ngtcp2
  # The TLS configuration of client connections.
  #
  # ```
  # tls = Ngtcp2::ClientTLS.new(alpn: {"h3"})
  # ```
  #
  # By default the server's certificate has to chain up to one of the system's
  # certificate authorities and match the name given to `Connection.client`.
  # Pass your own *context* to change the authorities, or to turn verification
  # off with `OpenSSL::SSL::VerifyMode::NONE`.
  #
  # With a *verifier*, nothing is verified but what it verifies. It is called
  # with the server's certificate and returns whether to accept it. OpenSSL then
  # still checks that the server has the private key. The context stays as it is, so
  # others who use it still verify what it says. This pins a certificate:
  #
  # ```
  # trusted = [Bytes.new(32)]
  # context = OpenSSL::SSL::Context::Client.new
  # tls = Ngtcp2::ClientTLS.new(context, alpn: {"h3"}, verifier: ->(certificate : Ngtcp2::Certificate) {
  #   trusted.includes?(certificate.fingerprint)
  # })
  # ```
  class ClientTLS < TLS
    # :nodoc:
    getter verifier : (Certificate -> Bool)?
    # The list of protocols in the form of the TLS extension.
    @alpn_list : Bytes
    # Stands for everything that decides which certificates are trusted.
    @trust : Bytes?

    def initialize(context : OpenSSL::SSL::Context::Client = OpenSSL::SSL::Context::Client.new,
                   *, alpn : Enumerable(String), @verifier : (Certificate -> Bool)? = nil)
      super(context, alpn)

      wire = IO::Memory.new
      @alpn.each do |protocol|
        wire.write_byte(protocol.bytesize.to_u8)
        wire << protocol
      end
      @alpn_list = wire.to_slice
      @trust = trust_of(context) unless @verifier

      if @verifier
        LibSSL.ssl_ctx_set_cert_verify_callback(context, ->TLSCallbacks.verify_certificate(LibCrypto::X509_STORE_CTX, Void*), nil)
      end

      LibSSL.ssl_ctx_ctrl(context, LibOpenSSLExt::CTRL_SET_SESS_CACHE_MODE,
        LibOpenSSLExt::SESS_CACHE_CLIENT | LibOpenSSLExt::SESS_CACHE_NO_INTERNAL, nil)
      LibOpenSSLExt.ctx_sess_set_new_cb(context, ->TLSCallbacks.new_session(LibSSL::SSL, LibOpenSSLExt::Session*))
    end

    # Hashes the authorities and the settings that OpenSSL verifies with. What it
    # looks up later in a directory of certificates cannot be part of it.
    private def trust_of(context : OpenSSL::SSL::Context::Client) : Bytes
      fingerprints = [] of Bytes
      certificates = LibOpenSSLExt.x509_store_get1_all_certs(LibSSL.ssl_ctx_get_cert_store(context)).as(LibOpenSSLExt::Stack*)
      TLS.openssl_error("Reading the certificate authorities failed") if certificates.null?
      until (certificate = LibOpenSSLExt.sk_pop(certificates).as(LibCrypto::X509)).null?
        fingerprints << Certificate.from(certificate).fingerprint
        LibCrypto.x509_free(certificate)
      end
      LibCrypto.sk_free(certificates)

      param = LibOpenSSLExt.ctx_get0_param(context)
      digest = Digest::SHA256.new
      digest << "#{LibOpenSSLExt.x509_verify_param_get_flags(param)} #{LibOpenSSLExt.x509_verify_param_get_depth(param)}"
      fingerprints.sort!.each { |fingerprint| digest << fingerprint }
      digest.final
    end

    # :nodoc:
    #
    # What to remember in tickets: nothing if nothing was verified, or by a
    # verifier, which is called again when resuming.
    def trust : Bytes
      (@trust if verify_peer?) || Bytes.empty
    end

    # Whether OpenSSL verifies the chain and the name of the certificate.
    def verify_peer? : Bool
      @verifier.nil? && @context.verify_mode.peer?
    end

    # :nodoc:
    #
    # Sets the name to ask for (SNI) and to verify.
    def configure(ssl : LibSSL::SSL, server_name : String?) : Nil
      LibOpenSSLExt.set_connect_state(ssl)
      unless LibNgtcp2Crypto.ossl_configure_client_session(ssl) == 0
        TLS.openssl_error("Preparing the SSL object for QUIC failed")
      end
      require_tls13(ssl)
      # Returns 0 on success.
      unless LibOpenSSLExt.set_alpn_protos(ssl, @alpn_list, @alpn_list.size) == 0
        TLS.openssl_error("Setting application protocols failed")
      end
      LibOpenSSLExt.set_verify(ssl, OpenSSL::SSL::VerifyMode::PEER, nil) if @verifier
      return unless server_name

      param = LibSSL.ssl_get0_param(ssl)
      if Socket::IPAddress.valid?(server_name)
        # RFC 6066 does not allow addresses in SNI.
        unless LibCrypto.x509_verify_param_set1_ip_asc(param, server_name) == 1
          TLS.openssl_error("Invalid server address #{server_name.inspect}")
        end
      else
        LibOpenSSLExt.set_hostflags(ssl, LibOpenSSLExt::CHECK_FLAG_NO_PARTIAL_WILDCARDS)
        unless LibCrypto.x509_verify_param_set1_host(param, server_name, server_name.bytesize) == 1 &&
               LibSSL.ssl_ctrl(ssl, LibSSL::SSLCtrl::SET_TLSEXT_HOSTNAME, LibSSL::TLSExt::NAMETYPE_host_name,
                 server_name.to_unsafe.as(Void*)) == 1
          TLS.openssl_error("Invalid server name #{server_name.inspect}")
        end
      end
    end

    # :nodoc:
    #
    # Returns *name* in the form certificates and SNI use.
    def normalize(name : String?) : String?
      if name.nil?
        return unless verify_peer?
        raise ArgumentError.new("Verifying the server's certificate requires a server name")
      end
      # The zone of a link-local address only means something to this machine.
      return name.partition('%')[0] if Socket::IPAddress.valid?(name)
      TLS.normalize?(name) || raise ArgumentError.new("Invalid server name: #{name.inspect}")
    end

    # :nodoc:
    def resume(ssl : LibSSL::SSL, ticket : SessionTicket, server_name : String?, version : UInt32) : Nil
      unless ticket.server_name == server_name
        raise ArgumentError.new("Session ticket is for server name #{ticket.server_name.inspect}, not #{server_name.inspect}")
      end
      raise ArgumentError.new("Session ticket is for QUIC version 0x#{ticket.version.to_s(16)}") unless ticket.version == version
      raise ArgumentError.new("Session ticket is for application protocol #{ticket.alpn.inspect}") unless ticket.alpn.in?(@alpn)
      if verify_peer? && !ticket.verified?
        raise ArgumentError.new("Session ticket is from a connection whose certificate was not verified")
      end
      # The certificate chain is not in the ticket, so it cannot be verified again.
      if verify_peer? && ticket.trust != trust
        raise ArgumentError.new("Session ticket is from a connection whose certificate was verified with other authorities")
      end

      pointer = ticket.session.to_unsafe
      session = LibOpenSSLExt.d2i_session(nil, pointerof(pointer), ticket.session.size)
      begin
        TLS.openssl_error("Invalid session ticket") if session.null?
        # The certificate is not sent again when resuming.
        if verifier = @verifier
          certificate = LibOpenSSLExt.session_get0_peer(session)
          if certificate.null? || !verifier.call(Certificate.from(certificate))
            raise CertificateError.new(LibOpenSSLExt::AD_BAD_CERTIFICATE.to_u8, "certificate of session ticket rejected by verifier")
          end
        end
        TLS.openssl_error("Unusable session ticket") unless LibOpenSSLExt.set_session(ssl, session) == 1
      ensure
        LibOpenSSLExt.session_free(session) unless session.null?
      end
    end
  end
end
