require "log"
require "openssl"
require "./ssl_session"

module Ngtcp2
  # Status of 0-RTT early data in a TLS connection
  #
  # This enum indicates whether early data (0-RTT) was attempted and
  # whether it was accepted by the server.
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
    Log = ::Log.for(self)

    enum Mode
      Client
      Server
    end

    @handle : LibSSL::SSL
    @mode : Mode
    @destroyed : Bool = false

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

    # Create a client SSL object from an SSL_CTX
    #
    # Returns a new SSL instance configured for client mode and QUIC.
    def self.client(ssl_ctx : LibSSL::SSLContext) : SSL
      new(LibSSL.ssl_new(ssl_ctx), Mode::Client)
    end

    # Create a server SSL object from an SSL_CTX
    #
    # Returns a new SSL instance configured for server mode and QUIC.
    def self.server(ssl_ctx : LibSSL::SSLContext) : SSL
      new(LibSSL.ssl_new(ssl_ctx), Mode::Server)
    end

    # Set SSL connect/accept state
    #
    # This calls SSL_set_connect_state for clients or SSL_set_accept_state
    # for servers.
    #
    # Returns self for method chaining.
    def activate! : self
      case @mode
      when .client?
        LibSSLExt.SSL_set_connect_state(@handle)
      when .server?
        LibSSLExt.SSL_set_accept_state(@handle)
      end
      self
    end

    # Set SNI hostname (client mode only)
    #
    # Sets the Server Name Indication hostname for TLS.
    # Only valid for client mode.
    #
    # Returns self for method chaining.
    def hostname=(hostname : String) : self
      LibSSLExt.SSL_ctrl(@handle, LibSSLExt::SSL_CTRL_SET_TLSEXT_HOSTNAME, LibSSLExt::TLSEXT_NAMETYPE_HOST_NAME, hostname.to_unsafe.as(Void*))
      self
    end

    # Associate app data (typically CryptoConnRef pointer)
    #
    # Sets application data on the SSL object, typically used
    # to store a pointer to the CryptoConnRef.
    #
    # Returns self for method chaining.
    def app_data=(data : Pointer(Void)) : self
      LibSSLExt.SSL_set_ex_data(@handle, 0, data)
      self
    end

    # Get app data from the SSL object
    #
    # Returns the application data pointer previously set with `app_data=`
    def app_data : Pointer(Void)
      LibSSLExt.SSL_get_ex_data(@handle, 0)
    end

    # Check if this SSL is in client mode
    def client? : Bool
      @mode.client?
    end

    # Check if this SSL is in server mode
    def server? : Bool
      @mode.server?
    end

    # Check if the SSL object has been destroyed
    def destroyed? : Bool
      @destroyed
    end

    # Returns the underlying handle for FFI integration
    #
    # Prefer using `to_unsafe` where possible.
    protected def handle : LibSSL::SSL
      @handle
    end

    # For FFI integration
    #
    # Returns the SSL handle as a void pointer for use with
    # ngtcp2 and OpenSSL functions.
    def to_unsafe : Pointer(Void)
      @handle.as(Pointer(Void))
    end

    # Extract current TLS session (for 0-RTT resumption)
    #
    # Extracts the SSL_SESSION from the current SSL connection.
    # This can be used to save the session for future 0-RTT resumption.
    #
    # Returns nil if no session is available (e.g., before handshake completes).
    def session : SSLSession?
      handle = LibSSLExt.SSL_get1_session(@handle)
      return nil if handle.null?
      SSLSession.new(handle)
    end

    # Restore a previous TLS session (for 0-RTT resumption)
    #
    # Sets a previously saved SSL_SESSION on the SSL object to enable
    # 0-RTT resumption. Must be called before the handshake.
    #
    # Returns true if the session was successfully set, false otherwise.
    def session=(session : SSLSession) : Bool
      result = LibSSLExt.SSL_set_session(@handle, session.to_unsafe)
      result == 1
    end

    # Check 0-RTT early data status
    #
    # Returns the status of early data (0-RTT) for this connection.
    def early_data_status : EarlyDataStatus
      status = LibSSLExt.SSL_get_early_data_status(@handle)
      EarlyDataStatus.new(status)
    end

    # Free the SSL object
    #
    # Calls SSL_free to release the SSL resources.
    # Safe to call multiple times (idempotent).
    def destroy : Nil
      return if @destroyed
      Log.debug { "Destroying SSL (mode=#{@mode})" }
      # Clear app_data before SSL_free per ngtcp2_crypto_ossl.h
      LibSSLExt.SSL_set_ex_data(@handle, 0, Pointer(Void).null)
      LibSSL.ssl_free(@handle)
      @destroyed = true
    end

    # Finalize the SSL object on garbage collection
    def finalize
      destroy
    end
  end
end
