module Ngtcp2
  class Connection
    # Connection Info

    # Returns a `ConnectionInfo` snapshot of RTT, congestion control, and packet statistics.
    #
    # ```
    # info = connection.connection_info
    # puts "Smoothed RTT: #{info.smoothed_rtt}, cwnd: #{info.cwnd}"
    # ```
    def connection_info : ConnectionInfo
      info = ConnectionInfo.new
      LibNgtcp2.ngtcp2_conn_get_conn_info_versioned(@handle, LibNgtcp2::NGTCP2_CONN_INFO_VERSION, info.to_unsafe)
      info
    end

    # Returns the negotiated QUIC version, or `0` if version negotiation has not completed yet.
    #
    # ```
    # version = connection.negotiated_version
    # puts "Negotiated QUIC version: 0x#{version.to_s(16)}"
    # ```
    def negotiated_version : UInt32
      LibNgtcp2.ngtcp2_conn_get_negotiated_version(@handle)
    end

    # Returns the QUIC version initially chosen by the client.
    #
    # ```
    # version = connection.client_chosen_version
    # puts "Client chosen version: 0x#{version.to_s(16)}"
    # ```
    def client_chosen_version : UInt32
      LibNgtcp2.ngtcp2_conn_get_client_chosen_version(@handle)
    end

    # Get the local transport parameters
    #
    # Returns a pointer to the local transport parameters structure.
    # Useful for debugging and understanding negotiated settings.
    #
    # ```
    # local_params = connection.local_transport_params
    # puts "Max idle timeout: #{local_params.value.max_idle_timeout}"
    # ```
    def local_transport_params : Pointer(LibNgtcp2::TransportParams)
      LibNgtcp2.ngtcp2_conn_get_local_transport_params(@handle)
    end

    # Get the remote transport parameters
    #
    # Returns a pointer to the remote transport parameters structure.
    # Useful for debugging and understanding what the peer negotiated.
    #
    # ```
    # remote_params = connection.remote_transport_params
    # puts "Peer max streams bidi: #{remote_params.value.initial_max_streams_bidi}"
    # ```
    def remote_transport_params : Pointer(LibNgtcp2::TransportParams)
      LibNgtcp2.ngtcp2_conn_get_remote_transport_params(@handle)
    end

    # Decode and set remote transport parameters
    #
    # Used when manually handling transport parameters from the TLS
    # QUIC transport parameters extension.
    #
    # ```
    # # Decode remote params from TLS extension
    # connection.decode_and_set_remote_transport_params(params_data)
    # ```
    def decode_and_set_remote_transport_params(data : Bytes)
      result = LibNgtcp2.ngtcp2_conn_decode_and_set_remote_transport_params(
        @handle,
        data.to_unsafe,
        LibC::SizeT.new(data.size)
      )
      Ngtcp2.check_error(result, "Failed to decode remote transport params")
    end

    # Encode local transport parameters for TLS
    #
    # Returns the encoded transport parameters as Bytes, or nil on error.
    #
    # ```
    # if params = connection.encode_local_transport_params
    #   # Send params in TLS QUIC transport parameters extension
    # end
    # ```
    def encode_local_transport_params : Bytes?
      buffer = Bytes.new(512) # Max typical transport params size
      written = LibNgtcp2.ngtcp2_conn_encode_local_transport_params(
        @handle,
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size)
      )
      return nil if written < 0
      buffer[0, written]
    end

    # Set local transport parameters
    #
    # This allows manually setting transport parameters instead of
    # passing them during connection creation.
    #
    # ```
    # params = TransportParams.new
    # params.max_idle_timeout(30.seconds)
    # connection.local_transport_params = params
    # ```
    def local_transport_params=(params : TransportParams)
      result = LibNgtcp2.ngtcp2_conn_set_local_transport_params_versioned(
        @handle,
        LibNgtcp2::NGTCP2_TRANSPORT_PARAMS_VERSION,
        params.to_unsafe
      )
      Ngtcp2.check_error(result, "Failed to set local transport params")
    end

    # 0-RTT Support (Early Data)

    # Encode transport parameters for 0-RTT resumption
    #
    # Returns the encoded transport parameters as Bytes, or nil on error.
    #
    # ```
    # if params = connection.encode_0rtt_transport_params
    #   # Save params with session ticket for 0-RTT resumption
    # end
    # ```
    def encode_0rtt_transport_params : Bytes?
      buffer = Bytes.new(512) # Max typical transport params size
      written = LibNgtcp2.ngtcp2_conn_encode_0rtt_transport_params(
        @handle,
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size)
      )
      return nil if written < 0
      buffer[0, written]
    end

    # Decode and set 0-RTT transport parameters
    #
    # Used when resuming a connection with 0-RTT.
    #
    # ```
    # # Load saved params from session ticket
    # connection.decode_and_set_0rtt_transport_params(saved_params)
    # ```
    def decode_and_set_0rtt_transport_params(data : Bytes)
      result = LibNgtcp2.ngtcp2_conn_decode_and_set_0rtt_transport_params(
        @handle,
        data.to_unsafe,
        LibC::SizeT.new(data.size)
      )
      Ngtcp2.check_error(result, "Failed to decode 0-RTT transport params")
    end

    # Notify the library that early data (0-RTT) was rejected
    #
    # Must be called when the TLS stack indicates 0-RTT was rejected.
    #
    # ```
    # connection.tls_early_data_rejected
    # ```
    def tls_early_data_rejected
      result = LibNgtcp2.ngtcp2_conn_tls_early_data_rejected(@handle)
      Ngtcp2.check_error(result, "Failed to handle early data rejection")
    end

    # Check if early data (0-RTT) was rejected
    #
    # ```
    # if connection.tls_early_data_rejected?
    #   puts "0-RTT was rejected, need to resend data"
    # end
    # ```
    def tls_early_data_rejected? : Bool
      LibNgtcp2.ngtcp2_conn_get_tls_early_data_rejected(@handle) != 0
    end

    # TLS Integration

    # Sets the native TLS handle (e.g. `CryptoContext#to_unsafe`) associated with this connection.
    #
    # ```
    # connection.tls_native_handle = crypto_ctx.to_unsafe
    # ```
    def tls_native_handle=(handle : Pointer(Void))
      LibNgtcp2.ngtcp2_conn_set_tls_native_handle(@handle, handle)
    end

    # Returns the native TLS handle previously configured with `tls_native_handle=`.
    #
    # ```
    # handle = connection.tls_native_handle
    # ```
    def tls_native_handle : Pointer(Void)
      LibNgtcp2.ngtcp2_conn_get_tls_native_handle(@handle)
    end

    # Submit TLS handshake data to be sent in CRYPTO frames
    #
    # This must be called during the TLS handshake when the TLS stack has
    # data to send (ClientHello, ServerHello, Certificate, etc.)
    #
    # ```
    # # In TLS message callback:
    # connection.submit_crypto_data(encryption_level, tls_data)
    # ```
    def submit_crypto_data(level : LibNgtcp2::EncryptionLevel, data : Bytes)
      result = LibNgtcp2.ngtcp2_conn_submit_crypto_data(
        @handle,
        level,
        data.to_unsafe,
        LibC::SizeT.new(data.size)
      )
      Ngtcp2.check_error(result, "Failed to submit crypto data")
    end

    # Submit a NEW_TOKEN frame (server only)
    #
    # Servers can send NEW_TOKEN frames to clients to provide tokens
    # for future 0-RTT connections and address validation.
    #
    # ```
    # # Server generates token for client
    # token = generate_address_token(client_addr)
    # connection.submit_new_token(token)
    # ```
    def submit_new_token(token : Bytes)
      result = LibNgtcp2.ngtcp2_conn_submit_new_token(
        @handle,
        token.to_unsafe,
        LibC::SizeT.new(token.size)
      )
      Ngtcp2.check_error(result, "Failed to submit new token")
    end

    # Notify ngtcp2 that the TLS handshake has completed
    #
    # This must be called when the TLS stack indicates that the handshake
    # is complete (after processing the final TLS message).
    #
    # ```
    # # When TLS reports handshake complete:
    # connection.tls_handshake_completed
    # ```
    def tls_handshake_completed
      result = LibNgtcp2.ngtcp2_conn_tls_handshake_completed(@handle)
      Ngtcp2.check_error(result, "Failed to complete TLS handshake")
    end

    # Set TLS error code for connection close
    #
    # This should be called when a TLS error occurs that will cause
    # connection termination.
    #
    # ```
    # connection.tls_error = LibNgtcp2::LibError::Crypto.value
    # ```
    def tls_error=(liberr : Int32)
      LibNgtcp2.ngtcp2_conn_set_tls_error(@handle, liberr)
    end

    # Get the TLS error code
    #
    # Returns the TLS error code that was set, or 0 if none.
    #
    # ```
    # error = connection.tls_error
    # ```
    def tls_error : Int32
      LibNgtcp2.ngtcp2_conn_get_tls_error(@handle)
    end

    # Set TLS alert code for connection close
    #
    # This should be called when a TLS alert is received or needs to be sent.
    #
    # ```
    # connection.tls_alert = 0x28_u8 # handshake_failure
    # ```
    def tls_alert=(alert : UInt8)
      LibNgtcp2.ngtcp2_conn_set_tls_alert(@handle, alert)
    end

    # Get the TLS alert code
    #
    # Returns the TLS alert code that was set, or 0 if none.
    #
    # ```
    # alert = connection.tls_alert
    # ```
    def tls_alert : UInt8
      LibNgtcp2.ngtcp2_conn_get_tls_alert(@handle)
    end

    # Key Installation (for custom TLS integration)

    # Install initial keys for encryption/decryption
    #
    # This is used for custom TLS integration. If using ngtcp2_crypto
    # helpers, this is handled automatically.
    #
    # ```
    # connection.install_initial_key(
    #   rx_aead_ctx, rx_iv, rx_hp_ctx,
    #   tx_aead_ctx, tx_iv, tx_hp_ctx,
    #   iv.size
    # )
    # ```
    def install_initial_key(
      rx_aead_ctx : LibNgtcp2::CryptoAeadCtx,
      rx_iv : Bytes,
      rx_hp_ctx : LibNgtcp2::CryptoCipherCtx,
      tx_aead_ctx : LibNgtcp2::CryptoAeadCtx,
      tx_iv : Bytes,
      tx_hp_ctx : LibNgtcp2::CryptoCipherCtx,
      ivlen : Int32,
    )
      result = LibNgtcp2.ngtcp2_conn_install_initial_key(
        @handle,
        pointerof(rx_aead_ctx), rx_iv.to_unsafe, pointerof(rx_hp_ctx),
        pointerof(tx_aead_ctx), tx_iv.to_unsafe, pointerof(tx_hp_ctx),
        LibC::SizeT.new(ivlen)
      )
      Ngtcp2.check_error(result, "Failed to install initial key")
    end

    # Install version negotiation initial keys
    #
    # Used for compatible version negotiation.
    #
    # ```
    # connection.install_vneg_initial_key(version, ...)
    # ```
    def install_vneg_initial_key(
      version : UInt32,
      rx_aead_ctx : LibNgtcp2::CryptoAeadCtx,
      rx_iv : Bytes,
      rx_hp_ctx : LibNgtcp2::CryptoCipherCtx,
      tx_aead_ctx : LibNgtcp2::CryptoAeadCtx,
      tx_iv : Bytes,
      tx_hp_ctx : LibNgtcp2::CryptoCipherCtx,
      ivlen : Int32,
    )
      result = LibNgtcp2.ngtcp2_conn_install_vneg_initial_key(
        @handle, version,
        pointerof(rx_aead_ctx), rx_iv.to_unsafe, pointerof(rx_hp_ctx),
        pointerof(tx_aead_ctx), tx_iv.to_unsafe, pointerof(tx_hp_ctx),
        LibC::SizeT.new(ivlen)
      )
      Ngtcp2.check_error(result, "Failed to install vneg initial key")
    end

    # Install RX handshake key
    #
    # ```
    # connection.install_rx_handshake_key(aead_ctx, iv, iv.size, hp_ctx)
    # ```
    def install_rx_handshake_key(
      aead_ctx : LibNgtcp2::CryptoAeadCtx,
      iv : Bytes,
      ivlen : Int32,
      hp_ctx : LibNgtcp2::CryptoCipherCtx,
    )
      result = LibNgtcp2.ngtcp2_conn_install_rx_handshake_key(
        @handle,
        pointerof(aead_ctx), iv.to_unsafe, LibC::SizeT.new(ivlen), pointerof(hp_ctx)
      )
      Ngtcp2.check_error(result, "Failed to install RX handshake key")
    end

    # Install TX handshake key
    #
    # ```
    # connection.install_tx_handshake_key(aead_ctx, iv, iv.size, hp_ctx)
    # ```
    def install_tx_handshake_key(
      aead_ctx : LibNgtcp2::CryptoAeadCtx,
      iv : Bytes,
      ivlen : Int32,
      hp_ctx : LibNgtcp2::CryptoCipherCtx,
    )
      result = LibNgtcp2.ngtcp2_conn_install_tx_handshake_key(
        @handle,
        pointerof(aead_ctx), iv.to_unsafe, LibC::SizeT.new(ivlen), pointerof(hp_ctx)
      )
      Ngtcp2.check_error(result, "Failed to install TX handshake key")
    end

    # Install 0-RTT key
    #
    # ```
    # connection.install_0rtt_key(aead_ctx, iv, iv.size, hp_ctx)
    # ```
    def install_0rtt_key(
      aead_ctx : LibNgtcp2::CryptoAeadCtx,
      iv : Bytes,
      ivlen : Int32,
      hp_ctx : LibNgtcp2::CryptoCipherCtx,
    )
      result = LibNgtcp2.ngtcp2_conn_install_0rtt_key(
        @handle,
        pointerof(aead_ctx), iv.to_unsafe, LibC::SizeT.new(ivlen), pointerof(hp_ctx)
      )
      Ngtcp2.check_error(result, "Failed to install 0-RTT key")
    end

    # Install RX 1-RTT key
    #
    # ```
    # connection.install_rx_key(secret, secret.size, aead_ctx, iv, iv.size, hp_ctx)
    # ```
    def install_rx_key(
      secret : Bytes,
      secretlen : Int32,
      aead_ctx : LibNgtcp2::CryptoAeadCtx,
      iv : Bytes,
      ivlen : Int32,
      hp_ctx : LibNgtcp2::CryptoCipherCtx,
    )
      result = LibNgtcp2.ngtcp2_conn_install_rx_key(
        @handle,
        secret.to_unsafe, LibC::SizeT.new(secretlen),
        pointerof(aead_ctx), iv.to_unsafe, LibC::SizeT.new(ivlen), pointerof(hp_ctx)
      )
      Ngtcp2.check_error(result, "Failed to install RX key")
    end

    # Install TX 1-RTT key
    #
    # ```
    # connection.install_tx_key(secret, secret.size, aead_ctx, iv, iv.size, hp_ctx)
    # ```
    def install_tx_key(
      secret : Bytes,
      secretlen : Int32,
      aead_ctx : LibNgtcp2::CryptoAeadCtx,
      iv : Bytes,
      ivlen : Int32,
      hp_ctx : LibNgtcp2::CryptoCipherCtx,
    )
      result = LibNgtcp2.ngtcp2_conn_install_tx_key(
        @handle,
        secret.to_unsafe, LibC::SizeT.new(secretlen),
        pointerof(aead_ctx), iv.to_unsafe, LibC::SizeT.new(ivlen), pointerof(hp_ctx)
      )
      Ngtcp2.check_error(result, "Failed to install TX key")
    end

    # Initiate key update (key rotation)
    #
    # This starts the QUIC key update process to rotate encryption keys.
    #
    # ```
    # connection.initiate_key_update(timestamp)
    # ```
    def initiate_key_update(timestamp : UInt64)
      result = LibNgtcp2.ngtcp2_conn_initiate_key_update(@handle, timestamp)
      Ngtcp2.check_error(result, "Failed to initiate key update")
    end

    # Crypto Context Management

    # Set initial crypto context
    #
    # ```
    # connection.initial_crypto_ctx = crypto_ctx
    # ```
    def initial_crypto_ctx=(ctx : LibNgtcp2::CryptoCtx)
      LibNgtcp2.ngtcp2_conn_set_initial_crypto_ctx(@handle, pointerof(ctx))
    end

    # Get initial crypto context
    #
    # Returns a pointer to the initial crypto context.
    #
    # ```
    # ctx = connection.initial_crypto_ctx
    # ```
    def initial_crypto_ctx : Pointer(LibNgtcp2::CryptoCtx)
      LibNgtcp2.ngtcp2_conn_get_initial_crypto_ctx(@handle)
    end

    # Set 1-RTT crypto context
    #
    # ```
    # connection.crypto_ctx = crypto_ctx
    # ```
    def crypto_ctx=(ctx : LibNgtcp2::CryptoCtx)
      LibNgtcp2.ngtcp2_conn_set_crypto_ctx(@handle, pointerof(ctx))
    end

    # Get 1-RTT crypto context
    #
    # Returns a pointer to the 1-RTT crypto context.
    #
    # ```
    # ctx = connection.crypto_ctx
    # ```
    def crypto_ctx : Pointer(LibNgtcp2::CryptoCtx)
      LibNgtcp2.ngtcp2_conn_get_crypto_ctx(@handle)
    end

    # Set 0-RTT crypto context
    #
    # ```
    # connection.zero_rtt_crypto_ctx = crypto_ctx
    # ```
    def zero_rtt_crypto_ctx=(ctx : LibNgtcp2::CryptoCtx)
      LibNgtcp2.ngtcp2_conn_set_0rtt_crypto_ctx(@handle, pointerof(ctx))
    end

    # Get 0-RTT crypto context
    #
    # Returns a pointer to the 0-RTT crypto context.
    #
    # ```
    # ctx = connection.zero_rtt_crypto_ctx
    # ```
    def zero_rtt_crypto_ctx : Pointer(LibNgtcp2::CryptoCtx)
      LibNgtcp2.ngtcp2_conn_get_0rtt_crypto_ctx(@handle)
    end

    # Set retry AEAD context
    #
    # Sets the AEAD context used for Retry packet integrity.
    #
    # ```
    # connection.set_retry_aead(aead, aead_ctx)
    # ```
    def set_retry_aead(aead : LibNgtcp2::CryptoAead, aead_ctx : LibNgtcp2::CryptoAeadCtx)
      LibNgtcp2.ngtcp2_conn_set_retry_aead(@handle, pointerof(aead), pointerof(aead_ctx))
    end
  end
end
