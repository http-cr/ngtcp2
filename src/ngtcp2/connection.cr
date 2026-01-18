module Ngtcp2
  # Crystal wrapper for ngtcp2 connection handle
  #
  # This wrapper provides a Crystal-friendly interface to ngtcp2 connection operations,
  # eliminating the need for manual pointer casting throughout the codebase.
  class Connection
    Log = ::Log.for(self)

    private enum Mode
      Client
      Server
    end

    @handle : Pointer(LibNgtcp2::Conn)
    @user_data : Void*  # Keep boxed callbacks alive
    @owns_handle : Bool # Track if this wrapper owns the handle (vs temporary wrapper)

    # Private constructor for wrapping existing handles
    private def initialize(@handle, @user_data = Pointer(Void).null, @owns_handle = false)
      raise ArgumentError.new("null connection handle") if @handle.null?
      Log.debug { "Wrapped existing connection handle (owns=#{@owns_handle})" }
    end

    # Private constructor for creating new connections
    private def initialize(
      mode : Mode,
      dcid : ConnectionID,
      scid : ConnectionID,
      path : Pointer(LibNgtcp2::Path),
      version : UInt32,
      callbacks : Callbacks,
      settings : Settings,
      transport_params : TransportParams,
    )
      # Box callbacks for ngtcp2 user_data
      @user_data = Memory.box(callbacks)
      @handle = Pointer(LibNgtcp2::Conn).null
      @owns_handle = true # New connections own their handle

      mem = LibNgtcp2.ngtcp2_mem_default
      result = case mode
               when Mode::Client
                 LibNgtcp2.ngtcp2_conn_client_new_versioned(
                   pointerof(@handle), dcid.to_unsafe, scid.to_unsafe, path, version,
                   LibNgtcp2::NGTCP2_CALLBACKS_VERSION, callbacks.to_unsafe,
                   LibNgtcp2::NGTCP2_SETTINGS_VERSION, settings.to_unsafe,
                   LibNgtcp2::NGTCP2_TRANSPORT_PARAMS_VERSION, transport_params.to_unsafe,
                   mem, @user_data
                 )
               when Mode::Server
                 LibNgtcp2.ngtcp2_conn_server_new_versioned(
                   pointerof(@handle), dcid.to_unsafe, scid.to_unsafe, path, version,
                   LibNgtcp2::NGTCP2_CALLBACKS_VERSION, callbacks.to_unsafe,
                   LibNgtcp2::NGTCP2_SETTINGS_VERSION, settings.to_unsafe,
                   LibNgtcp2::NGTCP2_TRANSPORT_PARAMS_VERSION, transport_params.to_unsafe,
                   mem, @user_data
                 )
               end

      Ngtcp2.check_error(result, "Failed to create #{mode.to_s.downcase} connection") if result && result != 0
      raise ArgumentError.new("Connection handle is null after successful creation") if @handle.null?
      Log.info { "Created #{mode.to_s.downcase} connection (dcid=#{dcid}, scid=#{scid})" }
    end

    # Factory method to create from a void pointer handle
    #
    # Note: This creates a lightweight wrapper without user_data.
    # Use client_new/server_new for full connection creation.
    def self.from_handle(handle : Pointer(Void)) : Connection
      new(handle.as(Pointer(LibNgtcp2::Conn)), Pointer(Void).null)
    end

    # Create a new client connection
    #
    # This wraps ngtcp2_conn_client_new_versioned with all required parameters.
    def self.client_new(
      dcid : ConnectionID,
      scid : ConnectionID,
      path : Pointer(LibNgtcp2::Path),
      version : UInt32,
      callbacks : Callbacks,
      settings : Settings,
      transport_params : TransportParams,
    ) : Connection
      new(Mode::Client, dcid, scid, path, version, callbacks, settings, transport_params)
    end

    # Create a new server connection
    #
    # This wraps ngtcp2_conn_server_new_versioned with all required parameters.
    def self.server_new(
      dcid : ConnectionID,
      scid : ConnectionID,
      path : Pointer(LibNgtcp2::Path),
      version : UInt32,
      callbacks : Callbacks,
      settings : Settings,
      transport_params : TransportParams,
    ) : Connection
      new(Mode::Server, dcid, scid, path, version, callbacks, settings, transport_params)
    end

    # Destroy the connection and free resources
    def destroy
      return if @handle.null?
      return unless @owns_handle # Only destroy if we own the handle
      Log.debug { "Destroying connection" }
      LibNgtcp2.ngtcp2_conn_del(@handle)
      @handle = Pointer(LibNgtcp2::Conn).null
    end

    # Finalize method called by GC to clean up resources
    def finalize
      destroy
    end

    # Check if the connection has been destroyed
    def destroyed? : Bool
      @handle.null?
    end

    # Process an incoming packet
    #
    # ```
    # result = connection.read_packet(path_storage, packet_data, timestamp)
    # ```
    def read_packet(
      path : PathStorage,
      data : Bytes,
      timestamp : UInt64,
      pkt_info : PacketInfo? = nil,
    ) : Int32
      LibNgtcp2.ngtcp2_conn_read_pkt_versioned(
        @handle,
        path.path,
        LibNgtcp2::NGTCP2_PKT_INFO_VERSION,
        pkt_info ? pkt_info.to_unsafe : Pointer(LibNgtcp2::PktInfo).null,
        data.to_unsafe,
        LibC::SizeT.new(data.size),
        timestamp
      )
    end

    # Generate an outgoing packet
    #
    # Returns the number of bytes written, or a negative error code.
    def write_packet(
      path : PathStorage,
      buffer : Bytes,
      timestamp : UInt64,
      pkt_info : PacketInfo? = nil,
    ) : Int32
      written = LibNgtcp2.ngtcp2_conn_write_pkt_versioned(
        @handle,
        path.path,
        LibNgtcp2::NGTCP2_PKT_INFO_VERSION,
        pkt_info ? pkt_info.to_unsafe : Pointer(LibNgtcp2::PktInfo).null,
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        timestamp
      )
      written.to_i32
    end

    # Write stream data to a packet
    #
    # Returns a tuple of {bytes_written, data_written} where:
    # - bytes_written: Total packet size (or negative error code)
    # - data_written: Number of stream data bytes included in packet
    #
    # ```
    # written, data_written = connection.write_stream(path, buffer, stream_id, vecs, flags, timestamp)
    # ```
    def write_stream(
      path : PathStorage,
      buffer : Bytes,
      stream_id : Int64,
      data : Array(LibNgtcp2::Vec),
      flags : UInt32,
      timestamp : UInt64,
      pkt_info : PacketInfo? = nil,
    ) : {Int32, Int64}
      datalen = LibC::SSizeT.zero
      datav = data.empty? ? Pointer(LibNgtcp2::Vec).null : data.to_unsafe
      datavcnt = LibC::SizeT.new(data.size)

      written = LibNgtcp2.ngtcp2_conn_writev_stream_versioned(
        @handle,
        path.path,
        LibNgtcp2::NGTCP2_PKT_INFO_VERSION,
        pkt_info ? pkt_info.to_unsafe : Pointer(LibNgtcp2::PktInfo).null,
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        pointerof(datalen),
        flags,
        stream_id,
        datav,
        datavcnt,
        timestamp
      )

      {written.to_i32, datalen.to_i64}
    end

    # Write a datagram to a packet
    #
    # Returns a tuple of {bytes_written, accepted} where:
    # - bytes_written: Number of bytes written to the buffer (negative on error)
    # - accepted: 1 if datagram was accepted, 0 if not
    #
    # ```
    # written, accepted = connection.write_datagram(path, buffer, dgram_id, data, flags, timestamp)
    # if accepted == 1
    #   puts "Datagram sent: #{written} bytes"
    # end
    # ```
    def write_datagram(
      path : PathStorage,
      buffer : Bytes,
      dgram_id : UInt64,
      data : Bytes,
      flags : UInt32,
      timestamp : UInt64,
      pkt_info : PacketInfo? = nil,
    ) : {Int32, Int32}
      accepted = LibC::Int.zero

      written = LibNgtcp2.ngtcp2_conn_write_datagram_versioned(
        @handle,
        path.path,
        LibNgtcp2::NGTCP2_PKT_INFO_VERSION,
        pkt_info ? pkt_info.to_unsafe : Pointer(LibNgtcp2::PktInfo).null,
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        pointerof(accepted),
        flags,
        dgram_id,
        data.to_unsafe,
        LibC::SizeT.new(data.size),
        timestamp
      )

      {written.to_i32, accepted.to_i32}
    end

    # Write a vectored datagram to a packet (scatter/gather I/O)
    #
    # Returns a tuple of {bytes_written, accepted} where:
    # - bytes_written: Number of bytes written to the buffer (negative on error)
    # - accepted: 1 if datagram was accepted, 0 if not
    #
    # ```
    # data = [LibNgtcp2::Vec.new(...), LibNgtcp2::Vec.new(...)]
    # written, accepted = connection.write_datagram_vectored(path, buffer, dgram_id, data, flags, timestamp)
    # ```
    def write_datagram_vectored(
      path : PathStorage,
      buffer : Bytes,
      dgram_id : UInt64,
      data : Array(LibNgtcp2::Vec),
      flags : UInt32,
      timestamp : UInt64,
      pkt_info : PacketInfo? = nil,
    ) : {Int32, Int32}
      accepted = LibC::Int.zero
      datav = data.empty? ? Pointer(LibNgtcp2::Vec).null : data.to_unsafe
      datavcnt = LibC::SizeT.new(data.size)

      written = LibNgtcp2.ngtcp2_conn_writev_datagram_versioned(
        @handle,
        path.path,
        LibNgtcp2::NGTCP2_PKT_INFO_VERSION,
        pkt_info ? pkt_info.to_unsafe : Pointer(LibNgtcp2::PktInfo).null,
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        pointerof(accepted),
        flags,
        dgram_id,
        datav,
        datavcnt,
        timestamp
      )

      {written.to_i32, accepted.to_i32}
    end

    # Open a bidirectional stream
    #
    # Returns a Stream wrapper for the newly created stream.
    #
    # ```
    # stream = connection.open_bidi_stream
    # stream.write(path, buffer, data, flags, timestamp)
    # ```
    def open_bidi_stream : Stream
      Stream.new(self, Stream::Direction::Bidi)
    end

    # Open a unidirectional stream
    #
    # Returns a Stream wrapper for the newly created stream.
    #
    # ```
    # stream = connection.open_uni_stream
    # stream.write(path, buffer, data, flags, timestamp)
    # ```
    def open_uni_stream : Stream
      Stream.new(self, Stream::Direction::Uni)
    end

    # Extend the connection-level flow control window
    #
    # This tells the peer that more data can be sent across all streams.
    def extend_max_offset(datalen : UInt64)
      LibNgtcp2.ngtcp2_conn_extend_max_offset(@handle, datalen)
    end

    # Extend the maximum number of bidirectional streams the peer can open
    #
    # ```
    # connection.extend_max_streams_bidi(10)
    # ```
    def extend_max_streams_bidi(count : Int32)
      LibNgtcp2.ngtcp2_conn_extend_max_streams_bidi(@handle, LibC::SizeT.new(count))
    end

    # Extend the maximum number of unidirectional streams the peer can open
    #
    # ```
    # connection.extend_max_streams_uni(10)
    # ```
    def extend_max_streams_uni(count : Int32)
      LibNgtcp2.ngtcp2_conn_extend_max_streams_uni(@handle, LibC::SizeT.new(count))
    end

    # Set the TLS native handle for this connection
    def tls_native_handle=(handle : Pointer(Void))
      LibNgtcp2.ngtcp2_conn_set_tls_native_handle(@handle, handle)
    end

    # Get the TLS native handle for this connection
    def tls_native_handle : Pointer(Void)
      LibNgtcp2.ngtcp2_conn_get_tls_native_handle(@handle)
    end

    # TLS Integration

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

    # Connection State Queries

    # Check if handshake has completed
    def handshake_completed? : Bool
      LibNgtcp2.ngtcp2_conn_get_handshake_completed(@handle) != 0
    end

    # Check if connection is in closing period
    def in_closing_period? : Bool
      LibNgtcp2.ngtcp2_conn_in_closing_period(@handle) != 0
    end

    # Check if connection is in draining period
    def in_draining_period? : Bool
      LibNgtcp2.ngtcp2_conn_in_draining_period(@handle) != 0
    end

    # Check if this is a server connection
    def server? : Bool
      LibNgtcp2.ngtcp2_conn_is_server(@handle) != 0
    end

    # Get the negotiated QUIC version
    #
    # Returns 0 if version negotiation hasn't completed yet.
    # This can be used to check if the connection is ready to send packets.
    def negotiated_version : UInt32
      LibNgtcp2.ngtcp2_conn_get_negotiated_version(@handle)
    end

    # Check if the stream is locally initiated
    #
    # Returns true if the stream was initiated by this endpoint,
    # false if it was initiated by the peer.
    #
    # ```
    # if connection.local_stream?(stream_id)
    #   puts "Stream #{stream_id} was initiated locally"
    # end
    # ```
    def local_stream?(stream_id : Int64) : Bool
      LibNgtcp2.ngtcp2_conn_is_local_stream(@handle, stream_id) != 0
    end

    # Connection Info

    # Get connection statistics
    def connection_info : ConnectionInfo
      info = ConnectionInfo.new
      LibNgtcp2.ngtcp2_conn_get_conn_info_versioned(@handle, 0, info.to_unsafe)
      info
    end

    # Get client chosen version
    def client_chosen_version : UInt32
      LibNgtcp2.ngtcp2_conn_get_client_chosen_version(@handle)
    end

    # Get negotiated version
    def negotiated_version : UInt32
      LibNgtcp2.ngtcp2_conn_get_negotiated_version(@handle)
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

    # Flow Control

    # Get remaining connection-level flow control window
    def max_data_left : UInt64
      LibNgtcp2.ngtcp2_conn_get_max_data_left(@handle)
    end

    # Get number of bidirectional streams that can be opened
    def streams_bidi_left : UInt64
      LibNgtcp2.ngtcp2_conn_get_streams_bidi_left(@handle)
    end

    # Get number of unidirectional streams that can be opened
    def streams_uni_left : UInt64
      LibNgtcp2.ngtcp2_conn_get_streams_uni_left(@handle)
    end

    # Shutdown a stream with an application error code
    # Sends RESET_STREAM (write direction) and STOP_SENDING (read direction)
    def shutdown_stream(stream_id : Int64, error_code : UInt64) : Int32
      LibNgtcp2.ngtcp2_conn_shutdown_stream(@handle, 0_u32, stream_id, error_code)
    end

    # Shutdown stream write direction with an application error code
    # Sends RESET_STREAM frame
    def shutdown_stream_write(stream_id : Int64, error_code : UInt64) : Int32
      LibNgtcp2.ngtcp2_conn_shutdown_stream_write(@handle, 0_u32, stream_id, error_code)
    end

    # Shutdown stream read direction with an application error code
    # Sends STOP_SENDING frame
    def shutdown_stream_read(stream_id : Int64, error_code : UInt64) : Int32
      LibNgtcp2.ngtcp2_conn_shutdown_stream_read(@handle, 0_u32, stream_id, error_code)
    end

    # Get remaining congestion window
    def cwnd_left : LibC::SizeT
      LibNgtcp2.ngtcp2_conn_get_cwnd_left(@handle)
    end

    # Timing

    # Get connection expiry time
    def expiry : UInt64
      LibNgtcp2.ngtcp2_conn_get_expiry(@handle)
    end

    # Handle connection expiry
    def handle_expiry(timestamp : UInt64)
      Log.trace { "Handling connection expiry at timestamp #{timestamp}" }
      result = LibNgtcp2.ngtcp2_conn_handle_expiry(@handle, timestamp)
      Ngtcp2.check_error(result) if result < 0
    end

    # Get PTO (Probe Timeout)
    def pto : UInt64
      LibNgtcp2.ngtcp2_conn_get_pto(@handle)
    end

    # Set keep-alive timeout
    #
    # ```
    # connection.keep_alive_timeout = 30.seconds
    # ```
    def keep_alive_timeout=(duration : Time::Span)
      LibNgtcp2.ngtcp2_conn_set_keep_alive_timeout(@handle, duration.total_nanoseconds.to_u64)
    end

    # Connection Migration

    # Initiate connection migration to a new path
    #
    # This starts the path validation process for the new path.
    #
    # ```
    # new_path = PathStorage.new(new_local, new_remote)
    # connection.initiate_migration(new_path, timestamp)
    # ```
    def initiate_migration(path : PathStorage, timestamp : UInt64)
      result = LibNgtcp2.ngtcp2_conn_initiate_migration(@handle, path.path, timestamp)
      Ngtcp2.check_error(result, "Failed to initiate migration")
    end

    # Initiate immediate path migration without validation
    #
    # Unlike `initiate_migration`, this performs migration without
    # path validation. This should only be used when the peer has
    # validated the path already (e.g., through PMTUD or explicit
    # path validation).
    #
    # Parameters:
    # - path: The new path to migrate to
    # - timestamp: Current timestamp
    #
    # ```
    # new_path = PathStorage.new(new_local, new_remote)
    # connection.initiate_immediate_migration(new_path, timestamp)
    # ```
    def initiate_immediate_migration(path : PathStorage, timestamp : UInt64)
      result = LibNgtcp2.ngtcp2_conn_initiate_immediate_migration(@handle, path.path, timestamp)
      Ngtcp2.check_error(result, "Failed to initiate immediate migration")
    end

    # Set user data for the current path
    #
    # This attaches application-specific data to the current path.
    # Useful for tracking path-specific context during connection
    # migration.
    #
    # Parameters:
    # - user_data: Pointer to application data
    #
    # ```
    # path_context = MyPathContext.new
    # connection.path_user_data = Box.box(path_context)
    # ```
    def path_user_data=(user_data : Void*)
      LibNgtcp2.ngtcp2_conn_set_path_user_data(@handle, user_data)
    end

    # Set the local address for this connection
    #
    # ```
    # local_addr = Socket::IPAddress.new("127.0.0.1", 8080)
    # connection.local_addr = local_addr
    # ```
    def local_addr=(addr : Socket::IPAddress)
      addr_struct = LibNgtcp2::Addr.new
      addr_struct.addr = addr.to_unsafe
      addr_struct.addrlen = addr.size
      LibNgtcp2.ngtcp2_conn_set_local_addr(@handle, pointerof(addr_struct))
    end

    # Get the current connection path
    #
    # Returns a pointer to the current path structure.
    def path : Pointer(LibNgtcp2::Path)
      LibNgtcp2.ngtcp2_conn_get_path(@handle)
    end

    # Get the maximum UDP payload size for the current path
    #
    # ```
    # max_size = connection.path_max_tx_udp_payload_size
    # ```
    def path_max_tx_udp_payload_size : Int32
      LibNgtcp2.ngtcp2_conn_get_path_max_tx_udp_payload_size(@handle).to_i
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

    # Connection ID Queries

    # Get the destination connection ID
    #
    # Returns the current destination CID as a ConnectionID.
    #
    # ```
    # dcid = connection.dcid
    # puts "DCID: #{dcid.to_hex}"
    # ```
    def dcid : ConnectionID
      cid_ptr = LibNgtcp2.ngtcp2_conn_get_dcid(@handle)
      ConnectionID.from_pointer(cid_ptr)
    end

    # Get the source connection IDs
    #
    # Returns an array of source connection IDs.
    #
    # ```
    # scids = connection.scid
    # scids.each { |cid| puts "SCID: #{cid.to_hex}" }
    # ```
    def scid : Array(ConnectionID)
      # Allocate buffer for up to 8 CIDs (typical max)
      buffer = Pointer(LibNgtcp2::CID).malloc(8)
      count = LibNgtcp2.ngtcp2_conn_get_scid(@handle, buffer, 8)

      result = Array(ConnectionID).new
      count.times do |i|
        result << ConnectionID.from_pointer(buffer + i)
      end
      result
    end

    # Get active destination connection IDs
    #
    # Returns an array of currently active destination connection IDs
    # with their associated metadata (sequence number, path, and
    # stateless reset token).
    #
    # ```
    # active_dcids = connection.active_dcid
    # active_dcids.each do |dcid_info|
    #   puts "Seq: #{dcid_info.sequence}, CID: #{dcid_info.cid.to_hex}"
    # end
    # ```
    def active_dcid : Array(ActiveConnectionID)
      # Allocate buffer for up to 8 active DCIDs
      buffer = Slice(LibNgtcp2::CidToken).new(8)
      count = LibNgtcp2.ngtcp2_conn_get_active_dcid(
        @handle,
        buffer.to_unsafe,
        LibC::SizeT.new(8)
      )

      result = Array(ActiveConnectionID).new
      count.times do |i|
        result << ActiveConnectionID.from_cid_token(buffer[i])
      end
      result
    end

    # Get the client's initial destination connection ID
    #
    # Returns the initial DCID that was sent by the client in its
    # first packet. This is useful for connection validation and
    # token generation.
    #
    # ```
    # initial_dcid = connection.client_initial_dcid
    # puts "Client initial DCID: #{initial_dcid.to_hex}"
    # ```
    def client_initial_dcid : ConnectionID
      cid_ptr = LibNgtcp2.ngtcp2_conn_get_client_initial_dcid(@handle)
      ConnectionID.from_pointer(cid_ptr)
    end

    # Additional State Queries

    # Check if the connection went through a retry
    #
    # ```
    # if connection.after_retry?
    #   puts "Connection was validated with retry packet"
    # end
    # ```
    def after_retry? : Bool
      LibNgtcp2.ngtcp2_conn_after_retry(@handle) != 0
    end

    # Get the connection close error information
    #
    # Returns the error that caused (or will cause) connection closure.
    #
    # ```
    # if ccerr = connection.connection_close_error
    #   puts "Connection closing: #{ccerr.error_code}"
    # end
    # ```
    def connection_close_error : LibNgtcp2::CcErr
      ccerr = LibNgtcp2::CcErr.new
      LibNgtcp2.ngtcp2_conn_get_ccerr(@handle, pointerof(ccerr))
      ccerr
    end

    # Get the send quantum
    #
    # Returns the optimal number of bytes to send in a single burst
    # for packet pacing and congestion control.
    #
    # This is used to determine how many bytes worth of packets to
    # coalesce into a single UDP datagram for optimal performance.
    #
    # ```
    # quantum = connection.send_quantum
    # # Send up to 'quantum' bytes in this transmission
    # ```
    def send_quantum : UInt64
      LibNgtcp2.ngtcp2_conn_get_send_quantum(@handle)
    end

    # Get maximum TX UDP payload size
    #
    # Returns the maximum UDP payload size for transmission.
    # This value is determined by path MTU discovery and
    # transport parameters.
    #
    # ```
    # max_size = connection.max_tx_udp_payload_size
    # buffer = Bytes.new(max_size)
    # ```
    def max_tx_udp_payload_size : UInt64
      LibNgtcp2.ngtcp2_conn_get_max_tx_udp_payload_size(@handle)
    end

    # Update packet transmission time
    #
    # Updates the internal tracking of when packets were transmitted.
    # This helps maintain accurate RTT measurements and pacing.
    #
    # Parameters:
    # - pkt_tx_time: The timestamp when the packet was actually sent
    #
    # ```
    # connection.update_pkt_tx_time(current_timestamp)
    # ```
    def update_pkt_tx_time(pkt_tx_time : UInt64) : Nil
      LibNgtcp2.ngtcp2_conn_update_pkt_tx_time(@handle, pkt_tx_time)
    end

    # Get connection timestamp
    #
    # Returns the connection's internal timestamp, which is updated
    # via various read/write operations.
    #
    # ```
    # ts = connection.timestamp
    # ```
    def timestamp : UInt64
      LibNgtcp2.ngtcp2_conn_get_timestamp(@handle)
    end

    # Connection Close

    # Write a connection close packet
    def write_connection_close(
      path : PathStorage,
      buffer : Bytes,
      ccerr : ConnectionCloseError,
      timestamp : UInt64,
      pkt_info : PacketInfo? = nil,
    ) : Int32
      Log.info { "Writing connection close packet (error_code=#{ccerr.error_code})" }
      written = LibNgtcp2.ngtcp2_conn_write_connection_close_versioned(
        @handle,
        path.path,
        LibNgtcp2::NGTCP2_PKT_INFO_VERSION,
        pkt_info ? pkt_info.to_unsafe : Pointer(LibNgtcp2::PktInfo).null,
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        ccerr.to_unsafe,
        timestamp
      )
      Ngtcp2.check_error(written.to_i32) if written < 0
      written.to_i32
    end

    # Write aggregate packets for improved performance
    #
    # Coalesces multiple QUIC packets into a single UDP datagram.
    # The write_pkt callback is called for each packet written.
    #
    # Returns the total number of bytes written, or a negative error code.
    def write_aggregate_pkt(
      path : PathStorage,
      buffer : Bytes,
      write_pkt : LibNgtcp2::WritePkt,
      timestamp : UInt64,
      pkt_info : PacketInfo? = nil,
    ) : {Int32, Int32}
      gsolen = LibC::SizeT.zero

      written = LibNgtcp2.ngtcp2_conn_write_aggregate_pkt_versioned(
        @handle,
        path.path,
        LibNgtcp2::NGTCP2_PKT_INFO_VERSION,
        pkt_info ? pkt_info.to_unsafe : Pointer(LibNgtcp2::PktInfo).null,
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        pointerof(gsolen),
        write_pkt,
        timestamp
      )

      Ngtcp2.check_error(written.to_i32) if written < 0
      {written.to_i32, gsolen.to_i32}
    end

    # Write aggregate packets with packet count limit
    #
    # Like write_aggregate_pkt but allows specifying the maximum number
    # of packets to write. If num_pkts is 0, writes as many as possible.
    #
    # Returns the total number of bytes written, or a negative error code.
    def write_aggregate_pkt2(
      path : PathStorage,
      buffer : Bytes,
      write_pkt : LibNgtcp2::WritePkt,
      num_pkts : Int32,
      timestamp : UInt64,
      pkt_info : PacketInfo? = nil,
    ) : {Int32, Int32}
      gsolen = LibC::SizeT.zero

      written = LibNgtcp2.ngtcp2_conn_write_aggregate_pkt2_versioned(
        @handle,
        path.path,
        LibNgtcp2::NGTCP2_PKT_INFO_VERSION,
        pkt_info ? pkt_info.to_unsafe : Pointer(LibNgtcp2::PktInfo).null,
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        pointerof(gsolen),
        write_pkt,
        LibC::SizeT.new(num_pkts),
        timestamp
      )

      Ngtcp2.check_error(written.to_i32) if written < 0
      {written.to_i32, gsolen.to_i32}
    end

    # Returns the raw connection pointer for FFI integration
    #
    # This allows Connection to be passed directly to ngtcp2 functions that
    # haven't been wrapped yet.
    def to_unsafe : Pointer(LibNgtcp2::Conn)
      @handle
    end
  end
end
