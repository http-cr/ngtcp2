require "log"
require "./session"
require "./ssl"
require "./crypto_conn_ref"

module Ngtcp2
  # Crystal wrapper for ngtcp2_crypto_ossl_ctx
  #
  # This class orchestrates the complete crypto setup for QUIC connections:
  # - Creates and manages SSL object from SSL_CTX
  # - Creates and manages CryptoConnRef for linking
  # - Creates and manages ngtcp2_crypto_ossl_ctx
  # - Links everything together properly
  # - Handles cleanup of all resources
  #
  # ## Usage
  #
  # ```
  # # Client setup
  # ssl_ctx = OpenSSL::SSL::Context::Client.new
  # ssl_ctx.alpn_protocols = ["h3"]
  # crypto_ctx = Ngtcp2::CryptoContext.client(ssl_ctx, hostname: "example.com")
  #
  # # After ngtcp2_conn is created:
  # crypto_ctx.connection_handle = connection.to_unsafe.as(Pointer(Void))
  # connection.tls_native_handle = crypto_ctx.to_unsafe
  #
  # # Server setup
  # ssl_ctx = OpenSSL::SSL::Context::Server.new
  # ssl_ctx.certificate_chain = "cert.pem"
  # ssl_ctx.private_key = "key.pem"
  # ssl_ctx.alpn_protocols = ["h3"]
  # crypto_ctx = Ngtcp2::CryptoContext.server(ssl_ctx)
  # ```
  class CryptoContext
    Log = ::Log.for(self)

    @handle : Pointer(LibCryptoOssl::CryptoOsslCtx)
    @ssl : SSL
    @crypto_conn_ref : CryptoConnRef
    @session : Session?

    # Create a client crypto context
    #
    # Parameters:
    # - ssl_ctx: The OpenSSL SSL context (Client)
    # - hostname: Optional SNI hostname for TLS
    #
    # Returns a configured CryptoContext ready for use with a client connection.
    def self.client(ssl_ctx : OpenSSL::SSL::Context::Client, hostname : String? = nil) : CryptoContext
      new(ssl_ctx, SSL::Mode::Client, hostname)
    end

    # Create a server crypto context
    #
    # Parameters:
    # - ssl_ctx: The OpenSSL SSL context (Server)
    #
    # Returns a configured CryptoContext ready for use with a server connection.
    def self.server(ssl_ctx : OpenSSL::SSL::Context::Server) : CryptoContext
      new(ssl_ctx, SSL::Mode::Server, nil)
    end

    @@ossl_initialized = false

    private def initialize(ssl_ctx : OpenSSL::SSL::Context, mode : SSL::Mode, hostname : String?)
      unless @@ossl_initialized
        LibCryptoOssl.ngtcp2_crypto_ossl_init
        @@ossl_initialized = true
      end
      Log.debug { "Creating crypto context (mode=#{mode}, hostname=#{hostname.inspect})" }

      # 1. Create CryptoConnRef internally
      @crypto_conn_ref = CryptoConnRef.new

      # 2. Create ngtcp2_crypto_ossl_ctx (2nd arg is SSL*, passed as null then set via ctx_set_ssl)
      @handle = uninitialized Pointer(LibCryptoOssl::CryptoOsslCtx)
      result = LibCryptoOssl.ngtcp2_crypto_ossl_ctx_new(
        pointerof(@handle),
        Pointer(Void).null
      )
      Ngtcp2.check_error(result, "Failed to create crypto context") if result != 0

      raise ArgumentError.new("Crypto context handle is null after successful creation") if @handle.null?

      # 3. Create SSL from SSL_CTX
      @ssl = case mode
             when .client? then SSL.client(ssl_ctx.to_unsafe)
             when .server? then SSL.server(ssl_ctx.to_unsafe)
             else               raise "Invalid mode"
             end

      # 4. Link SSL to crypto context
      @session = Session.new(@ssl.to_unsafe.as(LibSSL::SSL))
      LibCryptoOssl.ngtcp2_crypto_ossl_ctx_set_ssl(@handle, @ssl.to_unsafe)

      # 5. Set app data to point to conn ref
      @ssl.app_data = @crypto_conn_ref.to_unsafe.as(Pointer(Void))

      # 6. Set hostname for SNI (client only)
      @ssl.hostname = hostname if hostname && mode.client?

      # 7. Activate SSL state
      @ssl.activate!

      Log.debug { "Crypto context initialization complete" }
    end

    # Set connection handle after ngtcp2_conn is created
    #
    # This links the crypto context back to the ngtcp2_conn handle.
    # Must be called after the ngtcp2 connection is created.
    #
    # Parameters:
    # - handle: The ngtcp2_conn pointer as a void pointer
    def connection_handle=(handle : Pointer(Void))
      @crypto_conn_ref.connection_handle = handle
    end

    # Get the SSL object
    #
    # Exposes the SSL object for inspection.
    # Direct manipulation via LibSSL functions should be avoided.
    getter ssl : SSL

    # Get the TLS session
    #
    # Returns the Session wrapper for the SSL object.
    def session : Session
      @session || raise "Session not initialized"
    end

    # For ngtcp2_conn_set_tls_native_handle
    #
    # Returns the underlying crypto context pointer.
    def to_unsafe : Pointer(Void)
      @handle.as(Pointer(Void))
    end

    # Destroy the crypto context and free resources
    #
    # Destroys the ngtcp2_crypto_ossl_ctx and SSL object.
    # Safe to call multiple times (idempotent).
    def destroy : Nil
      return if @handle.null?
      Log.debug { "Destroying crypto context" }
      LibCryptoOssl.ngtcp2_crypto_ossl_ctx_del(@handle)
      @ssl.destroy
      @handle = Pointer(LibCryptoOssl::CryptoOsslCtx).null
    end

    # Check if the crypto context has been destroyed
    def destroyed? : Bool
      @handle.null?
    end

    # Finalize the crypto context on garbage collection
    def finalize
      destroy
    end
  end
end
