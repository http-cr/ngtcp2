require "openssl"
require "./bindings/lib_ssl_ext"

module Ngtcp2
  # TLS Session wrapper for OpenSSL
  #
  # Provides a high-level interface for TLS session operations
  # used by QUIC connections.
  # :nodoc:
  class Session
    @handle : LibSSL::SSL

    def initialize(@handle : LibSSL::SSL)
    end

    # Set the hostname for SNI (Server Name Indication)
    def hostname=(hostname : String) : Int64
      LibSSLExt.SSL_ctrl(@handle, LibSSLExt::SSL_CTRL_SET_TLSEXT_HOSTNAME, LibSSLExt::TLSEXT_NAMETYPE_HOST_NAME, hostname.to_unsafe.as(Void*))
    end

    # Set the session to client mode (initiate handshake)
    def set_connect_state : Nil
      LibSSLExt.SSL_set_connect_state(@handle)
    end

    # Set the session to server mode (accept handshake)
    def set_accept_state : Nil
      LibSSLExt.SSL_set_accept_state(@handle)
    end

    # Store application data pointer in the session
    def app_data=(data : Void*) : Int32
      LibSSLExt.SSL_set_ex_data(@handle, 0, data)
    end

    # Retrieve application data pointer from the session
    def app_data : Void*
      LibSSLExt.SSL_get_ex_data(@handle, 0)
    end

    # Get the native OpenSSL handle for the TLS session
    def to_unsafe : Void*
      @handle.as(Void*)
    end

    # Free the TLS session resources
    def free : Nil
      LibSSLExt.SSL_free(@handle)
    end

    # Access the raw SSL handle
    def handle : LibSSL::SSL
      @handle
    end
  end
end
