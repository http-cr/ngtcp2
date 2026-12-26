module Ngtcp2
  class Connection
    # The application protocol negotiated. Nil until it is.
    def alpn : String?
      conn
      LibSSL.ssl_get0_alpn_selected(@native.ssl, out protocol, out size)
      String.new(protocol, size) unless protocol.null? || size == 0
    end

    # For clients, the name to verify the server's certificate against, in the
    # form used in certificates. For servers, the DNS name the client asked for
    # (SNI), as it was sent. Nil if there is none, or not yet.
    def server_name : String?
      return @server_name unless server?
      conn
      name = LibSSL.ssl_get_servername(@native.ssl, LibSSL::TLSExt::NAMETYPE_host_name)
      String.new(name) unless name.null?
    end

    # The certificate the peer presented. Nil until it did, and for clients that
    # did not.
    #
    # Whether it can be trusted depends on the verification configured in
    # `ClientTLS` or `ServerTLS`.
    def peer_certificate : Certificate?
      conn
      x509 = LibOpenSSLExt.get0_peer_certificate(@native.ssl)
      Certificate.from(x509) unless x509.null?
    end

    # Whether the handshake resumed an earlier session.
    def session_resumed? : Bool
      conn
      LibOpenSSLExt.session_reused(@native.ssl) != 0
    end

    # What became of early data (0-RTT).
    #
    # A client may treat it as delivered only if it was accepted. If it was
    # rejected, all streams are gone; see `Callbacks#on_early_data_rejected`.
    def early_data_status : EarlyDataStatus
      completed = handshake_completed?
      status = LibOpenSSLExt.get_early_data_status(@native.ssl)
      if server?
        status == LibOpenSSLExt::EARLY_DATA_ACCEPTED ? EarlyDataStatus::Accepted : EarlyDataStatus::NotOffered
      elsif !@early_data_offered
        EarlyDataStatus::NotOffered
      elsif status == LibOpenSSLExt::EARLY_DATA_ACCEPTED
        EarlyDataStatus::Accepted
      else
        completed ? EarlyDataStatus::Rejected : EarlyDataStatus::Pending
      end
    end

    # :nodoc:
    #
    # RFC 9001 section 8.2. OpenSSL does not mind if transport parameters are
    # missing.
    def fail_without_transport_params : NoReturn
      raise CryptoError.new(LibOpenSSLExt::AD_MISSING_EXTENSION.to_u8, "missing extension: quic_transport_parameters")
    end

    # :nodoc:
    def choose_host(ssl : LibSSL::SSL, name : String?) : Nil
      unless @client_hello_seen
        @client_hello_name = name
        @client_hello_seen = true
      end
      @matched_host = @tls.as(ServerTLS).choose_host(ssl, name, @session_context)
    end

    # :nodoc:
    def restore_matched_host(ssl : LibSSL::SSL) : Nil
      if (host = @matched_host) && LibOpenSSLExt.get_ssl_ctx(ssl) != host.to_unsafe
        LibSSL.ssl_set_ssl_ctx(ssl, host)
      end
    end

    # :nodoc:
    #
    # Before early data is accepted.
    def check_resumed_client : Nil
      ssl = @native.ssl
      return if LibOpenSSLExt.session_reused(ssl) == 0
      return unless LibSSL.ssl_ctx_get_verify_mode(LibOpenSSLExt.get_ssl_ctx(ssl)).fail_if_no_peer_cert? && peer_certificate.nil?
      raise CertificateError.new(LibOpenSSLExt::AD_CERTIFICATE_REQUIRED.to_u8, "certificate required")
    end

    # :nodoc:
    def complete_handshake(conn : LibNgtcp2::Conn*) : Nil
      # RFC 9001 section 8.1. OpenSSL does not mind a server that ignores ALPN.
      unless alpn.try &.in?(@tls.alpn)
        LibNgtcp2.conn_set_tls_alert(conn, LibOpenSSLExt::AD_NO_APPLICATION_PROTOCOL.to_u8)
        raise CryptoError.new(LibOpenSSLExt::AD_NO_APPLICATION_PROTOCOL.to_u8)
      end
      verify_server_handshake(conn) if server?
      if @early_data_offered && LibOpenSSLExt.get_early_data_status(@native.ssl) != LibOpenSSLExt::EARLY_DATA_ACCEPTED
        # Calls back.
        LibNgtcp2.conn_tls_early_data_rejected(conn)
        @failure.try { |failure| raise failure }
      end
    end

    private def verify_server_handshake(conn : LibNgtcp2::Conn*) : Nil
      # RFC 8446 section 4.1.2: the client must not change SNI across a
      # HelloRetryRequest.
      if @client_hello_seen && server_name != @client_hello_name
        LibNgtcp2.conn_set_tls_alert(conn, LibOpenSSLExt::AD_ILLEGAL_PARAMETER.to_u8)
        raise CryptoError.new(LibOpenSSLExt::AD_ILLEGAL_PARAMETER.to_u8, "server name changed after HelloRetryRequest")
      end
      if (host = @matched_host) && LibOpenSSLExt.get_ssl_ctx(@native.ssl) != host.to_unsafe
        LibNgtcp2.conn_set_tls_alert(conn, LibOpenSSLExt::AD_INTERNAL_ERROR.to_u8)
        raise CryptoError.new(LibOpenSSLExt::AD_INTERNAL_ERROR.to_u8, "host context was overridden by on_server_name")
      end
      # Defense in depth: ensure the final SSL_CTX's client verification mode
      # is enforced (for example, if an `on_server_name` hook switched to a
      # context whose ALPN callback bypassed `TLSCallbacks.select_alpn`, or
      # a session resumed without presenting a required certificate).
      context = LibOpenSSLExt.get_ssl_ctx(@native.ssl)
      expected_mode = LibSSL.ssl_ctx_get_verify_mode(context)
      if expected_mode.fail_if_no_peer_cert? && peer_certificate.nil?
        LibNgtcp2.conn_set_tls_alert(conn, LibOpenSSLExt::AD_CERTIFICATE_REQUIRED.to_u8)
        raise CertificateError.new(LibOpenSSLExt::AD_CERTIFICATE_REQUIRED.to_u8, "certificate required")
      end
      actual_mode = LibOpenSSLExt.get_verify_mode(@native.ssl)
      if expected_mode.value != actual_mode && expected_mode.peer?
        LibNgtcp2.conn_set_tls_alert(conn, LibOpenSSLExt::AD_INTERNAL_ERROR.to_u8)
        raise CryptoError.new(LibOpenSSLExt::AD_INTERNAL_ERROR.to_u8, "client verification mode was not applied; prepare on_server_name contexts with ServerTLS#prepare")
      end
    end

    # :nodoc:
    def receive_session(session : LibOpenSSLExt::Session*) : Nil
      return unless callback = @callbacks.session_ticket
      return unless (version = self.version) && (alpn = self.alpn)
      params = Bytes.new(512)
      size = LibNgtcp2.conn_encode_0rtt_transport_params(conn, params, params.size)
      raise LibraryError.for(size) if size < 0

      der = Bytes.new(LibOpenSSLExt.i2d_session(session, nil))
      pointer = der.to_unsafe
      LibOpenSSLExt.i2d_session(session, pointerof(pointer))

      tls = @tls.as(ClientTLS)
      early_data = LibOpenSSLExt.session_get_max_early_data(session) > 0
      callback.call(self, SessionTicket.new(@server_name, alpn, version, tls.verify_peer?, early_data, params[0, size], der, tls.trust))
    end

    private def crypto_error : CryptoError
      conn = @native.conn
      alert = LibNgtcp2.conn_get_tls_alert(conn)
      alert = 80_u8 if alert == 0 # internal_error
      verification = LibOpenSSLExt.get_verify_result(@native.ssl)
      detail =
        if verification != 0
          LibOpenSSLExt.x509_verify_cert_error_string(verification)
        else
          LibOpenSSLExt.err_reason_error_string(LibOpenSSLExt.err_peek_last_error)
        end
      message = String.new(detail) unless detail.null?
      LibOpenSSLExt.err_clear_error
      # From bad_certificate to certificate_unknown, unknown_ca, certificate_required.
      if alert.in?(42_u8..46_u8) || alert.in?(48_u8, 116_u8)
        CertificateError.new(alert, message)
      else
        CryptoError.new(alert, message)
      end
    end
  end
end
