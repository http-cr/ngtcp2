module Ngtcp2
  # Common base of `ClientTLS` and `ServerTLS`: an OpenSSL context prepared for
  # QUIC, which any number of connections, in any threads, can share.
  abstract class TLS
    # The context. It has been changed for QUIC, so it should not be used for
    # anything else, and must not be changed while connections use it.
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
      # Fails only for a version unknown to OpenSSL.
      LibSSL.ssl_ctx_ctrl(@context, LibOpenSSLExt::CTRL_SET_MIN_PROTO_VERSION, LibOpenSSLExt::TLS1_3_VERSION, nil)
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
