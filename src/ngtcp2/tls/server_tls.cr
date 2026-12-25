require "digest/sha256"
require "./tls"

module Ngtcp2
  # The TLS configuration of server connections.
  #
  # ```
  # context = OpenSSL::SSL::Context::Server.new
  # context.certificate_chain = "server.crt"
  # context.private_key = "server.key"
  # tls = Ngtcp2::ServerTLS.new(context, alpn: {"h3"})
  # ```
  #
  # Clients that offer none of the protocols in *alpn*, or no protocols at all,
  # are turned away with the alert `no_application_protocol`.
  #
  # To verify client certificates set the verify mode and the authorities of the
  # context. To choose a certificate by server name, make a `ServerTLS` of every
  # context with the same *alpn*, and return the contexts from the
  # `OpenSSL::SSL::Context::Server#on_server_name` hook of the main one.
  #
  # With *early_data* clients that resume a session can send data before the
  # handshake is complete (0-RTT). An attacker can replay such data. OpenSSL
  # makes sure that each ticket is used for it only once per process, but another
  # server with the same ticket keys cannot know; so act on early data only if
  # doing it twice is harmless. For this OpenSSL keeps up to 20480 sessions, or
  # about 20 MB, per context.
  class ServerTLS < TLS
    getter? early_data : Bool

    def initialize(context : OpenSSL::SSL::Context::Server, *, alpn : Enumerable(String), @early_data : Bool = false)
      super(context, alpn)
      LibOpenSSLExt.ctx_set_client_hello_cb(context, ->TLSCallbacks.client_hello(LibSSL::SSL, LibC::Int*, Void*), nil)
      LibSSL.ssl_ctx_set_alpn_select_cb(context, ->TLSCallbacks.select_alpn(LibSSL::SSL, UInt8**, UInt8*, UInt8*, LibC::Int, Void*), nil)
      # QUIC limits early data by flow control instead (RFC 9001 section 4.6.1).
      LibOpenSSLExt.ctx_set_max_early_data(context, @early_data ? UInt32::MAX : 0_u32)
    end

    # :nodoc:
    #
    # Sessions can only be resumed in the same session ID context, so that
    # clients never act on transport parameters that are out of date.
    def configure(ssl : LibSSL::SSL, params : TransportParams, version : UInt32) : Nil
      LibOpenSSLExt.set_accept_state(ssl)
      context = IO::Memory.new
      context.write_bytes(version, IO::ByteFormat::BigEndian)
      params.write_early_data_context(context)
      @alpn.each { |protocol| context << protocol << '\0' }
      digest = Digest::SHA256.digest(context.to_slice)
      unless LibOpenSSLExt.set_session_id_context(ssl, digest, digest.size) == 1
        TLS.openssl_error("Setting the session ID context failed")
      end
      unless LibNgtcp2Crypto.ossl_configure_server_session(ssl) == 0
        TLS.openssl_error("Preparing the SSL object for QUIC failed")
      end
      return unless @early_data
      unless LibOpenSSLExt.set_quic_tls_early_data_enabled(ssl, 1) == 1
        TLS.openssl_error("Enabling early data failed")
      end
    end

    # :nodoc:
    #
    # Returns the position in *offered*, the list a client sent, of the protocol
    # to use, or nil.
    def select_alpn(offered : Bytes) : {Int32, UInt8}?
      @alpn.each do |protocol|
        position = 0
        while position < offered.size
          size = offered[position]
          position += 1
          break if position + size > offered.size
          return {position, size} if offered[position, size] == protocol.to_slice
          position += size
        end
      end
    end
  end
end
