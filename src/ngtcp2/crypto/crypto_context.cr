require "log"
require "../session"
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
    # Logger for `Ngtcp2::CryptoContext` events.
    Log = ::Log.for(self)

    @handle : Pointer(LibCryptoOssl::CryptoOsslCtx)
    @ssl : SSL
    @crypto_conn_ref : CryptoConnRef
    @session : Session?

    # Creates a client `CryptoContext` from an OpenSSL client context and optional SNI *hostname*.
    #
    # ```
    # ssl_ctx = OpenSSL::SSL::Context::Client.new
    # ssl_ctx.alpn_protocols = ["h3"]
    # crypto_ctx = Ngtcp2::CryptoContext.client(ssl_ctx, hostname: "example.com")
    # ```
    def self.client(ssl_ctx : OpenSSL::SSL::Context::Client, hostname : String? = nil) : CryptoContext
      new(ssl_ctx, SSL::Mode::Client, hostname)
    end

    # Creates a server `CryptoContext` from an OpenSSL server context.
    #
    # ```
    # ssl_ctx = OpenSSL::SSL::Context::Server.new
    # ssl_ctx.certificate_chain = "cert.pem"
    # ssl_ctx.private_key = "key.pem"
    # crypto_ctx = Ngtcp2::CryptoContext.server(ssl_ctx)
    # ```
    def self.server(ssl_ctx : OpenSSL::SSL::Context::Server) : CryptoContext
      new(ssl_ctx, SSL::Mode::Server, nil)
    end

    private def initialize(ssl_ctx : OpenSSL::SSL::Context, mode : SSL::Mode, hostname : String?)
      Ngtcp2.init_crypto_ossl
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

    # Links this crypto context back to the underlying `ngtcp2_conn` *handle*.
    #
    # Must be called after the `Connection` is created.
    #
    # ```
    # crypto_ctx.connection_handle = connection.to_unsafe.as(Pointer(Void))
    # ```
    def connection_handle=(handle : Pointer(Void))
      @crypto_conn_ref.connection_handle = handle
    end

    # Returns the wrapped `SSL` object for inspection or session management.
    #
    # ```
    # status = crypto_ctx.ssl.early_data_status
    # ```
    getter ssl : SSL

    # Returns the `Session` wrapper for the underlying SSL handle.
    #
    # ```
    # session = crypto_ctx.session
    # ```
    def session : Session
      @session || raise "Session not initialized"
    end

    # Returns the underlying `ngtcp2_crypto_ossl_ctx*` pointer for `Connection#tls_native_handle=`.
    #
    # ```
    # connection.tls_native_handle = crypto_ctx.to_unsafe
    # ```
    def to_unsafe : Pointer(Void)
      @handle.as(Pointer(Void))
    end

    # Destroys the crypto context and frees the associated `ngtcp2_crypto_ossl_ctx` and `SSL` resources.
    #
    # Safe to call multiple times (idempotent).
    #
    # ```
    # crypto_ctx.destroy
    # ```
    def destroy : Nil
      return if @handle.null?
      Log.debug { "Destroying crypto context" }
      LibCryptoOssl.ngtcp2_crypto_ossl_ctx_del(@handle)
      @ssl.destroy
      @handle = Pointer(LibCryptoOssl::CryptoOsslCtx).null
    end

    # Returns `true` if `destroy` has already been called on this context.
    #
    # ```
    # crypto_ctx.destroy
    # crypto_ctx.destroyed? # => true
    # ```
    def destroyed? : Bool
      @handle.null?
    end

    # Releases native resources if the context is garbage collected before `destroy`.
    #
    # ```
    # # Invoked automatically by the GC; prefer calling `destroy` explicitly.
    # crypto_ctx.destroy
    # ```
    def finalize
      destroy
    end
  end
end
