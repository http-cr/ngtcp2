require "log"
require "openssl"
require "./ssl_session"

module Ngtcp2
  # Status of 0-RTT early data in a TLS connection.
  #
  # Indicates whether early data (0-RTT) was attempted and whether it was
  # accepted by the server.
  #
  # ```
  # case ssl.early_data_status
  # when .accepted?
  #   puts "0-RTT accepted"
  # when .rejected?
  #   puts "0-RTT rejected, resending as 1-RTT"
  # when .not_sent?
  #   puts "No 0-RTT attempted"
  # end
  # ```
  enum EarlyDataStatus
    # No early data was sent
    NotSent = 0
    # Early data was sent but rejected by the server
    Rejected = 1
    # Early data was sent and accepted by the server
    Accepted = 2
  end

  # Crystal wrapper for SSL objects used with ngtcp2
  #
  # This class encapsulates the SSL object lifecycle and provides
  # ngtcp2-specific configuration methods. It hides LibSSL::SSL
  # from public APIs.
  #
  # IMPORTANT: QUIC does not use BIO-based I/O. The ngtcp2 library
  # handles the TLS handshake internally via callbacks.
  #
  # ## Usage
  #
  # ```
  # # Create and configure SSL for QUIC (done automatically in constructor)
  # ssl = Ngtcp2::SSL.client(ssl_ctx)
  #
  # # Set connection-specific settings
  # ssl.hostname = "example.com" # Client only
  # ssl.app_data = crypto_conn_ref_ptr
  # ssl.activate!
  #
  # # Cleanup (or rely on finalization)
  # ssl.destroy
  # ```
  class SSL
    # Logger for `Ngtcp2::SSL` events.
    Log = ::Log.for(self)

    # Role of an `Ngtcp2::SSL` instance (client or server).
    #
    # ```
    # ssl = Ngtcp2::SSL.new(raw_ssl, Ngtcp2::SSL::Mode::Client)
    # ```
    enum Mode
      # Client TLS endpoint mode.
      Client
      # Server TLS endpoint mode.
      Server
    end

    @handle : LibSSL::SSL
    @mode : Mode
    @destroyed : Bool = false

    # Wraps an existing `LibSSL::SSL` *handle* and configures it for QUIC in *mode*.
    #
    # Raises `ArgumentError` if *handle* is null, or `Ngtcp2::Error` if QUIC
    # session configuration fails.
    #
    # ```
    # ssl = Ngtcp2::SSL.new(LibSSL.ssl_new(ssl_ctx), Ngtcp2::SSL::Mode::Client)
    # ```
    def initialize(@handle, @mode = Mode::Client)
      raise ArgumentError.new("null SSL handle") if @handle.null?
      Ngtcp2.init_crypto_ossl
      Log.debug { "Created SSL (mode=#{@mode})" }

      # Configure for QUIC
      Log.debug { "Configuring SSL for QUIC (mode=#{@mode})" }
      result = case @mode
               when .client?
                 LibCryptoOssl.ngtcp2_crypto_ossl_configure_client_session(@handle.as(Pointer(Void)))
               when .server?
                 LibCryptoOssl.ngtcp2_crypto_ossl_configure_server_session(@handle.as(Pointer(Void)))
               else
                 raise ArgumentError.new("Invalid SSL mode")
               end
      Ngtcp2.check_error(result, "Failed to configure SSL session for QUIC (#{@mode} mode)") if result != 0
    end

    # Creates a client `SSL` object from an OpenSSL `SSL_CTX` and configures it for QUIC.
    #
    # ```
    # ssl_ctx = OpenSSL::SSL::Context::Client.new
    # ssl = Ngtcp2::SSL.client(ssl_ctx.to_unsafe)
    # ```
    def self.client(ssl_ctx : LibSSL::SSLContext) : SSL
      new(LibSSL.ssl_new(ssl_ctx), Mode::Client)
    end

    # Creates a server `SSL` object from an OpenSSL `SSL_CTX` and configures it for QUIC.
    #
    # ```
    # ssl_ctx = OpenSSL::SSL::Context::Server.new
    # ssl = Ngtcp2::SSL.server(ssl_ctx.to_unsafe)
    # ```
    def self.server(ssl_ctx : LibSSL::SSLContext) : SSL
      new(LibSSL.ssl_new(ssl_ctx), Mode::Server)
    end

    # Sets the OpenSSL handshake state (`SSL_set_connect_state` for clients,
    # `SSL_set_accept_state` for servers).
    #
    # Returns `self` for method chaining.
    #
    # ```
    # ssl.activate!
    # ```
    def activate! : self
      case @mode
      when .client?
        LibSSLExt.SSL_set_connect_state(@handle)
      when .server?
        LibSSLExt.SSL_set_accept_state(@handle)
      end
      self
    end

    # Sets the SNI (Server Name Indication) hostname for client connections.
    #
    # Returns `self` for method chaining.
    #
    # ```
    # ssl.hostname = "example.com"
    # ```
    def hostname=(hostname : String) : self
      LibSSLExt.SSL_ctrl(@handle, LibSSLExt::SSL_CTRL_SET_TLSEXT_HOSTNAME, LibSSLExt::TLSEXT_NAMETYPE_HOST_NAME, hostname.to_unsafe.as(Void*))
      self
    end

    # Stores an application data pointer in OpenSSL ex_data slot 0.
    #
    # Returns `self` for method chaining.
    #
    # ```
    # ssl.app_data = user_ptr
    # ```
    def app_data=(data : Pointer(Void)) : self
      LibSSLExt.SSL_set_ex_data(@handle, 0, data)
      self
    end

    # Returns the application data pointer previously set with `app_data=`.
    #
    # ```
    # ptr = ssl.app_data
    # ```
    def app_data : Pointer(Void)
      LibSSLExt.SSL_get_ex_data(@handle, 0)
    end

    # Returns `true` if this `SSL` instance was created in client mode.
    #
    # ```
    # ssl.client? # => true
    # ```
    def client? : Bool
      @mode.client?
    end

    # Returns `true` if this `SSL` instance was created in server mode.
    #
    # ```
    # ssl.server? # => false
    # ```
    def server? : Bool
      @mode.server?
    end

    # Returns `true` if `destroy` has already been called on this `SSL` object.
    #
    # ```
    # ssl.destroy
    # ssl.destroyed? # => true
    # ```
    def destroyed? : Bool
      @destroyed
    end

    # Returns the underlying handle for FFI integration.
    #
    # Prefer using `to_unsafe` where possible.
    protected def handle : LibSSL::SSL
      @handle
    end

    # Returns the underlying `SSL*` handle as a `Pointer(Void)` for FFI calls.
    #
    # ```
    # raw_ptr = ssl.to_unsafe
    # ```
    def to_unsafe : Pointer(Void)
      @handle.as(Pointer(Void))
    end

    # Extracts the current `SSLSession` for 0-RTT resumption, or returns `nil`
    # if no session is available yet.
    #
    # ```
    # if session = ssl.session
    #   saved_bytes = session.to_bytes
    # end
    # ```
    def session : SSLSession?
      handle = LibSSLExt.SSL_get1_session(@handle)
      return nil if handle.null?
      SSLSession.new(handle)
    end

    # Restores a previously saved `SSLSession` for 0-RTT resumption.
    #
    # Must be called before the handshake begins. Returns `true` on success.
    #
    # ```
    # if restored = Ngtcp2::SSLSession.from_bytes(saved_bytes)
    #   ssl.session = restored
    # end
    # ```
    def session=(session : SSLSession) : Bool
      result = LibSSLExt.SSL_set_session(@handle, session.to_unsafe)
      result == 1
    end

    # Returns the `EarlyDataStatus` indicating whether 0-RTT early data was
    # not sent, rejected, or accepted.
    #
    # ```
    # if ssl.early_data_status.accepted?
    #   puts "0-RTT early data accepted"
    # end
    # ```
    def early_data_status : EarlyDataStatus
      status = LibSSLExt.SSL_get_early_data_status(@handle)
      EarlyDataStatus.new(status)
    end

    # Releases the underlying OpenSSL `SSL` handle.
    #
    # Safe to call multiple times (idempotent).
    #
    # ```
    # ssl.destroy
    # ```
    def destroy : Nil
      return if @destroyed
      Log.debug { "Destroying SSL (mode=#{@mode})" }
      # Clear app_data before SSL_free per ngtcp2_crypto_ossl.h
      LibSSLExt.SSL_set_ex_data(@handle, 0, Pointer(Void).null)
      LibSSL.ssl_free(@handle)
      @destroyed = true
    end

    # Releases native resources on garbage collection if `destroy` was not called.
    #
    # ```
    # # Invoked automatically by the GC; prefer calling `destroy` explicitly.
    # ssl.destroy
    # ```
    def finalize
      destroy
    end
  end
end
