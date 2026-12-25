module Ngtcp2
  # :nodoc:
  #
  # The functions ngtcp2 calls, named and declared like the fields of
  # `ngtcp2_callbacks`. `spec/ngtcp2/abi_spec.cr` checks their types and
  # parameter names against the header.
  module Trampolines
    # The callbacks to give to ngtcp2. Those that would only report an event nobody asked
    # for stay unset.
    def self.for(callbacks : Callbacks) : LibNgtcp2::Callbacks
      cb = LibNgtcp2::Callbacks.new
      cb.client_initial = ->LibNgtcp2Crypto.client_initial_cb
      cb.recv_client_initial = ->LibNgtcp2Crypto.recv_client_initial_cb
      cb.recv_crypto_data = ->LibNgtcp2Crypto.recv_crypto_data_cb
      cb.encrypt = ->LibNgtcp2Crypto.encrypt_cb
      cb.decrypt = ->LibNgtcp2Crypto.decrypt_cb
      cb.hp_mask = ->LibNgtcp2Crypto.hp_mask_cb
      cb.recv_retry = ->LibNgtcp2Crypto.recv_retry_cb
      cb.update_key = ->LibNgtcp2Crypto.update_key_cb
      cb.delete_crypto_aead_ctx = ->LibNgtcp2Crypto.delete_crypto_aead_ctx_cb
      cb.delete_crypto_cipher_ctx = ->LibNgtcp2Crypto.delete_crypto_cipher_ctx_cb
      cb.get_path_challenge_data2 = ->LibNgtcp2Crypto.get_path_challenge_data2_cb
      cb.version_negotiation = ->LibNgtcp2Crypto.version_negotiation_cb

      {% begin %}
        {% always = %w(handshake_completed acked_stream_data_offset rand get_new_connection_id2 recv_stateless_reset2 stream_close2 tls_early_data_rejected) %}
        {% optional = {
             handshake_confirmed:           "handshake_confirmed",
             stream_open:                   "stream_open",
             recv_stream_data:              "stream_data",
             stream_reset:                  "stream_reset",
             recv_stop_sending:             "stop_sending",
             extend_max_local_streams_bidi: "extend_max_local_streams_bidi",
             extend_max_local_streams_uni:  "extend_max_local_streams_uni",
             extend_max_stream_data:        "extend_max_stream_data",
             extend_max_data:               "extend_max_data",
             recv_datagram:                 "datagram",
             ack_datagram:                  "datagram_acked",
             lost_datagram:                 "datagram_lost",
             remove_connection_id:          "connection_id_removed",
             dcid_status2:                  "connection_id_status",
             begin_path_validation:         "begin_path_validation",
             path_validation:               "path_validation",
             select_preferred_addr:         "select_preferred_address",
             recv_new_token:                "new_token",
             recv_version_negotiation:      "version_negotiation",
             recv_rx_key:                   "rx_key",
             recv_tx_key:                   "tx_key",
           } %}
        {% for method in @type.class.methods %}
          {% name = method.name.stringify %}
          {% pointer = "->Trampolines.#{method.name}(#{method.args.map(&.restriction).splat})".id %}
          {% if always.includes?(name) %}
            cb.{{ name.id }} = {{ pointer }}
          {% elsif optional[name] %}
            cb.{{ name.id }} = {{ pointer }} if callbacks.{{ optional[name].id }}
          {% end %}
        {% end %}
      {% end %}
      cb
    end

    def self.handshake_completed(conn : LibNgtcp2::Conn*, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.complete_handshake(conn)
        connection.callbacks.handshake_completed.try &.call(connection)
        # ngtcp2 confirms the handshake to clients only. For servers it is the
        # same event (RFC 9001 section 4.1.2).
        connection.callbacks.handshake_confirmed.try &.call(connection) if connection.server? && !connection.destroyed?
      end
    end

    def self.handshake_confirmed(conn : LibNgtcp2::Conn*, user_data : Void*) : Int32
      Connection.dispatch(user_data) { |connection| connection.callbacks.handshake_confirmed.try &.call(connection) }
    end

    def self.stream_open(conn : LibNgtcp2::Conn*, stream_id : Int64, user_data : Void*) : Int32
      Connection.dispatch(user_data) { |connection| connection.callbacks.stream_open.try &.call(connection, stream_id) }
    end

    def self.recv_stream_data(conn : LibNgtcp2::Conn*, flags : UInt32, stream_id : Int64, offset : UInt64,
                              data : UInt8*, datalen : LibC::SizeT, user_data : Void*, stream_user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        fin = flags & LibNgtcp2::STREAM_DATA_FLAG_FIN != 0
        early = flags & LibNgtcp2::STREAM_DATA_FLAG_0RTT != 0
        connection.callbacks.stream_data.try &.call(connection, stream_id, view(data, datalen), fin, offset, early)
      end
    end

    def self.acked_stream_data_offset(conn : LibNgtcp2::Conn*, stream_id : Int64, offset : UInt64, datalen : UInt64,
                                      user_data : Void*, stream_user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.release_stream_data(stream_id, offset + datalen)
        connection.callbacks.stream_data_acked.try &.call(connection, stream_id, offset, datalen)
      end
    end

    def self.stream_close2(conn : LibNgtcp2::Conn*, flags : UInt32, stream_id : Int64, rx_app_error_code : UInt64,
                           tx_app_error_code : UInt64, user_data : Void*, stream_user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.release_stream_data(stream_id)
        rx = rx_app_error_code if flags & LibNgtcp2::STREAM_CLOSE2_FLAG_RX_APP_ERROR_CODE_SET != 0
        tx = tx_app_error_code if flags & LibNgtcp2::STREAM_CLOSE2_FLAG_TX_APP_ERROR_CODE_SET != 0
        connection.callbacks.stream_close.try &.call(connection, stream_id, rx, tx)
      end
    end

    def self.stream_reset(conn : LibNgtcp2::Conn*, stream_id : Int64, final_size : UInt64, app_error_code : UInt64,
                          user_data : Void*, stream_user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.callbacks.stream_reset.try &.call(connection, stream_id, final_size, app_error_code)
      end
    end

    def self.recv_stop_sending(conn : LibNgtcp2::Conn*, stream_id : Int64, app_error_code : UInt64,
                               user_data : Void*, stream_user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.callbacks.stop_sending.try &.call(connection, stream_id, app_error_code)
      end
    end

    def self.extend_max_local_streams_bidi(conn : LibNgtcp2::Conn*, max_streams : UInt64, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.callbacks.extend_max_local_streams_bidi.try &.call(connection, max_streams)
      end
    end

    def self.extend_max_local_streams_uni(conn : LibNgtcp2::Conn*, max_streams : UInt64, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.callbacks.extend_max_local_streams_uni.try &.call(connection, max_streams)
      end
    end

    def self.extend_max_stream_data(conn : LibNgtcp2::Conn*, stream_id : Int64, max_data : UInt64,
                                    user_data : Void*, stream_user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.callbacks.extend_max_stream_data.try &.call(connection, stream_id, max_data)
      end
    end

    def self.extend_max_data(conn : LibNgtcp2::Conn*, max_data : UInt64, user_data : Void*) : Int32
      Connection.dispatch(user_data) { |connection| connection.callbacks.extend_max_data.try &.call(connection, max_data) }
    end

    def self.recv_datagram(conn : LibNgtcp2::Conn*, flags : UInt32, data : UInt8*, datalen : LibC::SizeT, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        early = flags & LibNgtcp2::DATAGRAM_FLAG_0RTT != 0
        connection.callbacks.datagram.try &.call(connection, view(data, datalen), early)
      end
    end

    def self.ack_datagram(conn : LibNgtcp2::Conn*, dgram_id : UInt64, user_data : Void*) : Int32
      Connection.dispatch(user_data) { |connection| connection.callbacks.datagram_acked.try &.call(connection, dgram_id) }
    end

    def self.lost_datagram(conn : LibNgtcp2::Conn*, dgram_id : UInt64, user_data : Void*) : Int32
      Connection.dispatch(user_data) { |connection| connection.callbacks.datagram_lost.try &.call(connection, dgram_id) }
    end

    def self.get_new_connection_id2(conn : LibNgtcp2::Conn*, cid : LibNgtcp2::CID*, token : LibNgtcp2::ResetToken*,
                                    cidlen : LibC::SizeT, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection_id, reset_token = connection.generate_connection_id(cidlen.to_i32)
        unless connection_id.size == cidlen
          raise ArgumentError.new("New connection ID has #{connection_id.size} bytes instead of #{cidlen}")
        end
        cid.value = connection_id.to_native
        token.value = reset_token.to_native
      end
    end

    def self.remove_connection_id(conn : LibNgtcp2::Conn*, cid : LibNgtcp2::CID*, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.callbacks.connection_id_removed.try &.call(connection, ConnectionID.new(cid.value))
      end
    end

    def self.dcid_status2(conn : LibNgtcp2::Conn*, type : ConnectionIDStatus, seq : UInt64, cid : LibNgtcp2::CID*,
                          token : LibNgtcp2::ResetToken*, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        # The connection ID of the handshake has no token unless a server sent it.
        reset_token = StatelessResetToken.new(token.value.data) unless token.null?
        connection.callbacks.connection_id_status.try &.call(connection, type, seq, ConnectionID.new(cid.value), reset_token)
      end
    end

    def self.begin_path_validation(conn : LibNgtcp2::Conn*, flags : UInt32, path : LibNgtcp2::Path*,
                                   fallback_path : LibNgtcp2::Path*, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        fallback = Path.from(fallback_path) unless fallback_path.null?
        connection.callbacks.begin_path_validation.try &.call(connection, Path.from(path), fallback)
      end
    end

    def self.path_validation(conn : LibNgtcp2::Conn*, flags : UInt32, path : LibNgtcp2::Path*, fallback_path : LibNgtcp2::Path*,
                             res : PathValidationResult, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        fallback = Path.from(fallback_path) unless fallback_path.null?
        connection.callbacks.path_validation.try &.call(connection, Path.from(path), res, fallback)
      end
    end

    def self.select_preferred_addr(conn : LibNgtcp2::Conn*, dest : LibNgtcp2::Path*, paddr : LibNgtcp2::PreferredAddr*, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        if (callback = connection.callbacks.select_preferred_address) && (address = PreferredAddress.from(paddr))
          callback.call(connection, address).try { |path| LibNgtcp2.path_copy(dest, path) }
        end
      end
    end

    def self.recv_new_token(conn : LibNgtcp2::Conn*, token : UInt8*, tokenlen : LibC::SizeT, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.callbacks.new_token.try &.call(connection, Bytes.new(token, tokenlen).dup)
      end
    end

    def self.recv_version_negotiation(conn : LibNgtcp2::Conn*, hd : LibNgtcp2::PktHd*, sv : UInt32*, nsv : LibC::SizeT, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.callbacks.version_negotiation.try &.call(connection, Slice.new(sv, nsv).to_a)
      end
    end

    def self.recv_stateless_reset2(conn : LibNgtcp2::Conn*, sr : LibNgtcp2::PktStatelessReset2*, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.stateless_reset = true
        connection.callbacks.stateless_reset.try &.call(connection)
      end
    end

    def self.recv_rx_key(conn : LibNgtcp2::Conn*, level : EncryptionLevel, user_data : Void*) : Int32
      Connection.dispatch(user_data) { |connection| connection.callbacks.rx_key.try &.call(connection, level) }
    end

    def self.recv_tx_key(conn : LibNgtcp2::Conn*, level : EncryptionLevel, user_data : Void*) : Int32
      Connection.dispatch(user_data) { |connection| connection.callbacks.tx_key.try &.call(connection, level) }
    end

    def self.tls_early_data_rejected(conn : LibNgtcp2::Conn*, user_data : Void*) : Int32
      Connection.dispatch(user_data) do |connection|
        connection.release_all_stream_data
        connection.callbacks.early_data_rejected.try &.call(connection)
      end
    end

    def self.rand(dest : UInt8*, destlen : LibC::SizeT, rand_ctx : LibNgtcp2::RandCtx*) : Void
      Connection.dispatch(rand_ctx.value.native_handle) { Random::Secure.random_bytes(Bytes.new(dest, destlen)) }
    end

    # `Settings` callbacks.

    def self.qlog_write(user_data : Void*, flags : UInt32, data : Void*, datalen : LibC::SizeT) : Void
      Connection.dispatch(user_data) do |connection|
        fin = flags & LibNgtcp2::QLOG_WRITE_FLAG_FIN != 0
        connection.callbacks.qlog.try &.call(connection, view(data.as(UInt8*), datalen), fin)
      end
    end

    def self.log_write(user_data : Void*, msg : UInt8*, len : LibC::SizeT) : Void
      Connection.dispatch(user_data) do |connection|
        connection.callbacks.log.try &.call(connection, String.new(msg, len).chomp)
      end
    end

    private def self.view(data : UInt8*, size : LibC::SizeT) : Bytes
      size == 0 ? Bytes.empty : Bytes.new(data, size, read_only: true)
    end
  end
end
