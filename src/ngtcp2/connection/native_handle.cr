module Ngtcp2
  # :nodoc:
  #
  # Owns the C objects of a connection, and frees them at the latest when it is
  # garbage collected. It has no references to its `Connection`: objects with
  # finalizers that are part of a cycle would never be collected.
  class NativeHandle
    getter ref : NativeRef*
    getter ssl : LibSSL::SSL
    getter ossl : LibNgtcp2Crypto::OsslCtx*
    getter conn = Pointer(LibNgtcp2::Conn).null
    # The SSL object refers to its context, and callbacks to the rest.
    @tls : TLS

    def initialize(@tls : TLS)
      @ssl = LibSSL.ssl_new(@tls.context)
      TLS.openssl_error("Creating an SSL object failed") if @ssl.null?
      @ossl = Pointer(LibNgtcp2Crypto::OsslCtx).null
      @ref = LibC.malloc(sizeof(NativeRef)).as(NativeRef*)
      if @ref.null?
        LibSSL.ssl_free(@ssl)
        raise RuntimeError.new("Allocating ngtcp2 connection state failed")
      end
      ref = NativeRef.new
      conn_ref = LibNgtcp2Crypto::ConnRef.new
      conn_ref.get_conn = ->NativeHandle.get_conn(LibNgtcp2Crypto::ConnRef*)
      ref.conn_ref = conn_ref
      @ref.value = ref

      # libngtcp2_crypto looks for it in the first place, and this shard in the other.
      {0, TLSCallbacks::INDEX}.each do |index|
        TLS.openssl_error("Storing the connection failed") unless LibOpenSSLExt.set_ex_data(@ssl, index, @ref.as(Void*)) == 1
      end
      status = LibNgtcp2Crypto.ossl_ctx_new(pointerof(@ossl), @ssl)
      raise LibraryError.for(status) unless status == 0
    end

    def self.get_conn(conn_ref : LibNgtcp2Crypto::ConnRef*) : LibNgtcp2::Conn*
      conn_ref.value.user_data.as(LibNgtcp2::Conn*)
    end

    def conn=(@conn : LibNgtcp2::Conn*)
      ref = @ref.value
      conn_ref = ref.conn_ref
      conn_ref.user_data = @conn.as(Void*)
      ref.conn_ref = conn_ref
      @ref.value = ref
      LibNgtcp2.conn_set_tls_native_handle(@conn, @ossl.as(Void*))
    end

    # The connection that callbacks are for. Not a reference as far as the
    # garbage collector is concerned.
    def owner=(connection : Connection)
      ref = @ref.value
      ref.owner = connection.as(Void*)
      @ref.value = ref
    end

    def released? : Bool
      @ref.null?
    end

    def release : Nil
      return if @ref.null?
      # Freeing the SSL object must not find a connection that is gone.
      LibOpenSSLExt.set_ex_data(@ssl, 0, nil)
      LibOpenSSLExt.set_ex_data(@ssl, TLSCallbacks::INDEX, nil)
      LibNgtcp2.conn_del(@conn) unless @conn.null?
      LibNgtcp2Crypto.ossl_ctx_del(@ossl) unless @ossl.null?
      # QUIC closes connections without telling OpenSSL, which would then forget
      # the session, so that a client could not resume it.
      LibOpenSSLExt.set_shutdown(@ssl, LibOpenSSLExt::SENT_SHUTDOWN | LibOpenSSLExt::RECEIVED_SHUTDOWN)
      LibSSL.ssl_free(@ssl)
      LibC.free(@ref.as(Void*))
      @ref = Pointer(NativeRef).null
      @conn = Pointer(LibNgtcp2::Conn).null
    end

    # Does nothing but free memory: anything that locks or allocates, like
    # logging, can deadlock or crash in here.
    def finalize
      return if @ref.null?
      # The connection is garbage too. ngtcp2 ends a qlog trace when deleting.
      ref = @ref.value
      ref.owner = Pointer(Void).null
      @ref.value = ref
      release
    end
  end
end
