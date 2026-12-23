require "openssl"
require "./bindings/lib_ssl_ext"

module Ngtcp2
  # Lightweight wrapper around an OpenSSL `SSL*` session handle used by QUIC connections.
  #
  # Exposed via `CryptoContext#session` for configuring SNI, handshake state,
  # and application data pointers on the underlying TLS handle.
  #
  # ```
  # session = crypto_ctx.session
  # session.hostname = "example.com"
  # ```
  class Session
    @handle : LibSSL::SSL

    # Wraps an existing `LibSSL::SSL` handle.
    #
    # ```
    # session = Ngtcp2::Session.new(ssl_handle)
    # ```
    def initialize(@handle : LibSSL::SSL)
    end

    # Sets the hostname for SNI (Server Name Indication).
    #
    # ```
    # session.hostname = "example.com"
    # ```
    def hostname=(hostname : String) : Int64
      LibSSLExt.SSL_ctrl(@handle, LibSSLExt::SSL_CTRL_SET_TLSEXT_HOSTNAME, LibSSLExt::TLSEXT_NAMETYPE_HOST_NAME, hostname.to_unsafe.as(Void*))
    end

    # Puts the TLS session into client mode so it initiates the handshake.
    #
    # ```
    # session.set_connect_state
    # ```
    def set_connect_state : Nil
      LibSSLExt.SSL_set_connect_state(@handle)
    end

    # Puts the TLS session into server mode so it accepts a client handshake.
    #
    # ```
    # session.set_accept_state
    # ```
    def set_accept_state : Nil
      LibSSLExt.SSL_set_accept_state(@handle)
    end

    # Stores an application data pointer in OpenSSL ex_data slot 0.
    #
    # ```
    # session.app_data = user_ptr
    # ```
    def app_data=(data : Void*) : Int32
      LibSSLExt.SSL_set_ex_data(@handle, 0, data)
    end

    # Retrieves the application data pointer stored in OpenSSL ex_data slot 0.
    #
    # ```
    # ptr = session.app_data
    # ```
    def app_data : Void*
      LibSSLExt.SSL_get_ex_data(@handle, 0)
    end

    # :nodoc:
    # Returns the native OpenSSL `SSL*` handle as a `Void*` pointer.
    #
    # ```
    # raw_ptr = session.to_unsafe
    # ```
    def to_unsafe : Void*
      @handle.as(Void*)
    end

    # Frees the underlying OpenSSL `SSL*` handle.
    #
    # ```
    # session.free
    # ```
    def free : Nil
      LibSSLExt.SSL_free(@handle)
    end

    # Returns the raw `LibSSL::SSL` handle.
    #
    # ```
    # ssl_handle = session.handle
    # ```
    def handle : LibSSL::SSL
      @handle
    end
  end
end
