require "log"

module Ngtcp2
  # Consolidated FFI callback wrapper for ngtcp2.
  #
  # This class provides a user-friendly proc/block-based API for registering
  # callbacks, while passing ALL ngtcp2 parameters through for maximum flexibility.
  #
  # ## Usage
  #
  # ```
  # callbacks = Ngtcp2::Callbacks.new(:client)
  #   .on_recv_stream_data do |conn, flags, stream_id, offset, data, stream_user_data|
  #     # Handle stream data with full access to all parameters
  #     fin = (flags & 0x01) != 0
  #     process_data(stream_id, data, fin)
  #   end
  #   .on_handshake_completed do |conn|
  #     # Handle handshake completion
  #   end
  #
  # user_data = Ngtcp2::Memory.box(callbacks)
  # connection = Ngtcp2::Connection.client_new(callbacks: callbacks, user_data: user_data, ...)
  # ```
  #
  # The callbacks instance boxes itself as user_data, and closures can capture
  # surrounding scope for maximum flexibility.
  class Callbacks
    # Logger for `Ngtcp2::Callbacks` dispatch events.
    Log = ::Log.for(self)

    # Endpoint role for configuring client- or server-specific crypto callbacks.
    #
    # ```
    # callbacks = Ngtcp2::Callbacks.new(Ngtcp2::Callbacks::Role::Client)
    # ```
    enum Role
      # Client QUIC endpoint role.
      Client
      # Server QUIC endpoint role.
      Server
    end

    # Callback invoked when the QUIC/TLS handshake completes (`conn`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::HandshakeCompletedProc = ->(conn : Ngtcp2::Connection) { }
    # ```
    alias HandshakeCompletedProc = Proc(Connection, Nil)

    # Callback invoked when the QUIC handshake is confirmed (`conn`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::HandshakeConfirmedProc = ->(conn : Ngtcp2::Connection) { }
    # ```
    alias HandshakeConfirmedProc = Proc(Connection, Nil)

    # Callback invoked when stream data arrives (`conn, flags, stream_id, offset, data, stream_user_data`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::RecvStreamDataProc = ->(conn : Ngtcp2::Connection, flags : UInt32, stream_id : Int64, offset : UInt64, data : Bytes, stream_user_data : Void*) { }
    # ```
    alias RecvStreamDataProc = Proc(Connection, UInt32, Int64, UInt64, Bytes, Void*, Nil)

    # Callback invoked when the peer opens a new remote stream (`conn, stream_id`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::StreamOpenProc = ->(conn : Ngtcp2::Connection, stream_id : Int64) { }
    # ```
    alias StreamOpenProc = Proc(Connection, Int64, Nil)

    # Callback invoked when a stream is closed (`conn, flags, stream_id, app_error_code, stream_user_data`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::StreamCloseProc = ->(conn : Ngtcp2::Connection, flags : UInt32, stream_id : Int64, app_error_code : UInt64, stream_user_data : Void*) { }
    # ```
    alias StreamCloseProc = Proc(Connection, UInt32, Int64, UInt64, Void*, Nil)

    # Callback invoked when a `RESET_STREAM` frame is received (`conn, stream_id, final_size, stream_user_data, app_error_code`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::StreamResetProc = ->(conn : Ngtcp2::Connection, stream_id : Int64, final_size : UInt64, stream_user_data : Void*, app_error_code : UInt64) { }
    # ```
    alias StreamResetProc = Proc(Connection, Int64, UInt64, Void*, UInt64, Nil)

    # Callback invoked when a `STOP_SENDING` frame is received (`conn, stream_id, app_error_code, stream_user_data`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::StreamStopSendingProc = ->(conn : Ngtcp2::Connection, stream_id : Int64, app_error_code : UInt64, stream_user_data : Void*) { }
    # ```
    alias StreamStopSendingProc = Proc(Connection, Int64, UInt64, Void*, Nil)

    # Callback invoked when sent stream data is acknowledged (`conn, stream_id, offset, datalen, stream_user_data`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::AckedStreamDataProc = ->(conn : Ngtcp2::Connection, stream_id : Int64, offset : UInt64, datalen : UInt64, stream_user_data : Void*) { }
    # ```
    alias AckedStreamDataProc = Proc(Connection, Int64, UInt64, UInt64, Void*, Nil)

    # Callback invoked when a QUIC `DATAGRAM` frame is received (`conn, flags, data`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::RecvDatagramProc = ->(conn : Ngtcp2::Connection, flags : UInt32, data : Bytes) { }
    # ```
    alias RecvDatagramProc = Proc(Connection, UInt32, Bytes, Nil)

    # Callback invoked when a sent datagram is acknowledged (`conn, dgram_id`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::AckDatagramProc = ->(conn : Ngtcp2::Connection, dgram_id : UInt64) { }
    # ```
    alias AckDatagramProc = Proc(Connection, UInt64, Nil)

    # Callback invoked when a sent datagram is declared lost (`conn, dgram_id`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::LostDatagramProc = ->(conn : Ngtcp2::Connection, dgram_id : UInt64) { }
    # ```
    alias LostDatagramProc = Proc(Connection, UInt64, Nil)

    # Callback invoked to fill a buffer with cryptographically secure random bytes (`dest, ctx, usage`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::RandProc = ->(dest : Bytes, ctx : Void*, usage : Int32) { Random::Secure.random_bytes(dest) }
    # ```
    alias RandProc = Proc(Bytes, Void*, Int32, Nil)

    # Callback invoked to generate a new Connection ID and 16-byte stateless reset token (`conn, cid, token, cidlen`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::GetNewConnectionIdProc = ->(conn : Ngtcp2::Connection, cid : Ngtcp2::ConnectionID, token : Bytes, cidlen : LibC::SizeT) { 0 }
    # ```
    alias GetNewConnectionIdProc = Proc(Connection, ConnectionID, Bytes, LibC::SizeT, Int32)

    # Callback invoked when a retired Connection ID can be removed (`conn, cid`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::RemoveConnectionIdProc = ->(conn : Ngtcp2::Connection, cid : Ngtcp2::ConnectionID) { }
    # ```
    alias RemoveConnectionIdProc = Proc(Connection, ConnectionID, Nil)

    # Callback invoked when the peer extends the maximum stream limit (`conn, max_streams`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::ExtendMaxStreamsProc = ->(conn : Ngtcp2::Connection, max_streams : UInt64) { }
    # ```
    alias ExtendMaxStreamsProc = Proc(Connection, UInt64, Nil)

    # Callback invoked when a stream's flow control window is extended (`conn, stream_id, max_data, stream_user_data`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::ExtendMaxStreamDataProc = ->(conn : Ngtcp2::Connection, stream_id : Int64, max_data : UInt64, stream_user_data : Void*) { }
    # ```
    alias ExtendMaxStreamDataProc = Proc(Connection, Int64, UInt64, Void*, Nil)

    # Callback invoked when path validation finishes (`conn, flags, path, old_path, res`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::PathValidationProc = ->(conn : Ngtcp2::Connection, flags : UInt32, path : Pointer(Ngtcp2::LibNgtcp2::Path), old_path : Pointer(Ngtcp2::LibNgtcp2::Path), res : Int32) { }
    # ```
    alias PathValidationProc = Proc(Connection, UInt32, Pointer(LibNgtcp2::Path), Pointer(LibNgtcp2::Path), Int32, Nil)

    # Callback invoked when path validation begins (`conn, path, old_path`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::BeginPathValidationProc = ->(conn : Ngtcp2::Connection, path : Pointer(Ngtcp2::LibNgtcp2::Path), old_path : Pointer(Ngtcp2::LibNgtcp2::Path)) { }
    # ```
    alias BeginPathValidationProc = Proc(Connection, Pointer(LibNgtcp2::Path), Pointer(LibNgtcp2::Path), Nil)

    # Callback invoked when a Destination Connection ID changes status (`conn, status_type, seq, cid, token`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::DcidStatusProc = ->(conn : Ngtcp2::Connection, status_type : Int32, seq : UInt64, cid : Ngtcp2::ConnectionID, token : Bytes) { }
    # ```
    alias DcidStatusProc = Proc(Connection, Int32, UInt64, ConnectionID, Bytes, Nil)

    # Callback invoked when the server sends a `NEW_TOKEN` frame (`conn, token`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::RecvNewTokenProc = ->(conn : Ngtcp2::Connection, token : Bytes) { }
    # ```
    alias RecvNewTokenProc = Proc(Connection, Bytes, Nil)

    # Callback invoked when a Version Negotiation packet is received (`conn, hd, sv, nsv`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::RecvVersionNegotiationProc = ->(conn : Ngtcp2::Connection, hd : Ngtcp2::LibNgtcp2::PktHd, sv : UInt32*, nsv : LibC::SizeT) { }
    # ```
    alias RecvVersionNegotiationProc = Proc(Connection, LibNgtcp2::PktHd, UInt32*, LibC::SizeT, Nil)

    # Callback invoked when a Stateless Reset packet is received (`conn, sr`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::RecvStatelessResetProc = ->(conn : Ngtcp2::Connection, sr : Ngtcp2::LibNgtcp2::PktStatelessReset) { }
    # ```
    alias RecvStatelessResetProc = Proc(Connection, LibNgtcp2::PktStatelessReset, Nil)

    # Callback invoked when a new RX encryption key is installed (`conn, level, crypto_ctx`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::RecvRxKeyProc = ->(conn : Ngtcp2::Connection, level : Int32, crypto_ctx : Void*) { }
    # ```
    alias RecvRxKeyProc = Proc(Connection, Int32, Void*, Nil)

    # Callback invoked when a new TX encryption key is installed (`conn, level, crypto_ctx`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::RecvTxKeyProc = ->(conn : Ngtcp2::Connection, level : Int32, crypto_ctx : Void*) { }
    # ```
    alias RecvTxKeyProc = Proc(Connection, Int32, Void*, Nil)

    # Callback invoked to select a server preferred address (`conn, dest, ipv4, ipv6`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::SelectPreferredAddrProc = ->(conn : Ngtcp2::Connection, dest : Pointer(Ngtcp2::LibNgtcp2::Path), ipv4 : Pointer(Ngtcp2::LibNgtcp2::Addr), ipv6 : Pointer(Ngtcp2::LibNgtcp2::Addr)) { }
    # ```
    alias SelectPreferredAddrProc = Proc(Connection, Pointer(LibNgtcp2::Path), Pointer(LibNgtcp2::Addr), Pointer(LibNgtcp2::Addr), Nil)

    # Callback invoked when 0-RTT early data is rejected by the server (`conn`).
    #
    # ```
    # cb : Ngtcp2::Callbacks::TlsEarlyDataRejectedProc = ->(conn : Ngtcp2::Connection) { }
    # ```
    alias TlsEarlyDataRejectedProc = Proc(Connection, Nil)

    @callbacks : Pointer(LibNgtcp2::Callbacks)
    @role : Role

    # Proc storage with ALL parameters and sensible defaults
    @handshake_completed : HandshakeCompletedProc = ->(_conn : Connection) { }
    @handshake_confirmed : HandshakeConfirmedProc = ->(_conn : Connection) { }
    @recv_stream_data : RecvStreamDataProc? # Required, no default
    @stream_open : StreamOpenProc = ->(_conn : Connection, _stream_id : Int64) { }
    @stream_close : StreamCloseProc = ->(_conn : Connection, _flags : UInt32, _stream_id : Int64, _app_error_code : UInt64, _stream_user_data : Void*) { }
    @stream_reset : StreamResetProc = ->(_conn : Connection, _stream_id : Int64, _final_size : UInt64, _stream_user_data : Void*, _app_error_code : UInt64) { }
    @stream_stop_sending : StreamStopSendingProc = ->(_conn : Connection, _stream_id : Int64, _app_error_code : UInt64, _stream_user_data : Void*) { }
    @acked_stream_data : AckedStreamDataProc = ->(_conn : Connection, _stream_id : Int64, _offset : UInt64, _datalen : UInt64, _stream_user_data : Void*) { }
    @recv_datagram : RecvDatagramProc = ->(_conn : Connection, _flags : UInt32, _data : Bytes) { }
    @ack_datagram : AckDatagramProc = ->(_conn : Connection, _dgram_id : UInt64) { }
    @lost_datagram : LostDatagramProc = ->(_conn : Connection, _dgram_id : UInt64) { }
    @rand : RandProc = ->(dest : Bytes, _ctx : Void*, _usage : Int32) {
      Random::Secure.random_bytes(dest)
    }
    @get_new_connection_id : GetNewConnectionIdProc = ->(_conn : Connection, cid : ConnectionID, token : Bytes, cidlen : LibC::SizeT) {
      Random::Secure.random_bytes(cid.data[0, cidlen.to_i])
      cid.datalen = cidlen
      Random::Secure.random_bytes(token[0, 16])
      0
    }
    @remove_connection_id : RemoveConnectionIdProc = ->(_conn : Connection, _cid : ConnectionID) { }
    @extend_max_local_streams_bidi : ExtendMaxStreamsProc = ->(_conn : Connection, _max_streams : UInt64) { }
    @extend_max_local_streams_uni : ExtendMaxStreamsProc = ->(_conn : Connection, _max_streams : UInt64) { }
    @extend_max_remote_streams_bidi : ExtendMaxStreamsProc = ->(_conn : Connection, _max_streams : UInt64) { }
    @extend_max_remote_streams_uni : ExtendMaxStreamsProc = ->(_conn : Connection, _max_streams : UInt64) { }
    @extend_max_stream_data : ExtendMaxStreamDataProc = ->(_conn : Connection, _stream_id : Int64, _max_data : UInt64, _stream_user_data : Void*) { }
    @path_validation : PathValidationProc?                  # Optional
    @begin_path_validation : BeginPathValidationProc?       # Optional
    @dcid_status : DcidStatusProc?                          # Optional
    @recv_new_token : RecvNewTokenProc?                     # Optional
    @recv_version_negotiation : RecvVersionNegotiationProc? # Optional
    @recv_stateless_reset : RecvStatelessResetProc?         # Optional
    @recv_rx_key : RecvRxKeyProc?                           # Optional
    @recv_tx_key : RecvTxKeyProc?                           # Optional
    @select_preferred_addr : SelectPreferredAddrProc?       # Optional
    @tls_early_data_rejected : TlsEarlyDataRejectedProc?    # Optional

    # Creates a new `Callbacks` registry for the given endpoint *role* (`:client`, `:server`, or `Role`).
    #
    # ```
    # callbacks = Ngtcp2::Callbacks.new(:client)
    # ```
    def initialize(role : Role | Symbol)
      @role = normalize_role(role)
      @callbacks = build_callbacks
      Log.debug { "Registered callbacks instance in global registry" }
    end

    # Registers a handler invoked when the QUIC/TLS handshake completes.
    #
    # ```
    # callbacks.on_handshake_completed do |conn|
    #   puts "Handshake complete!"
    # end
    # ```
    def on_handshake_completed(&block : HandshakeCompletedProc) : self
      @handshake_completed = block
      self
    end

    # Registers a handler invoked when the QUIC handshake is confirmed by the peer.
    #
    # ```
    # callbacks.on_handshake_confirmed do |conn|
    #   puts "Handshake confirmed!"
    # end
    # ```
    def on_handshake_confirmed(&block : HandshakeConfirmedProc) : self
      @handshake_confirmed = block
      self
    end

    # Registers a handler invoked when stream data is received from the peer.
    #
    # ```
    # callbacks.on_recv_stream_data do |conn, flags, stream_id, offset, data, stream_user_data|
    #   puts "Stream #{stream_id}: #{data.size} bytes at offset #{offset}"
    # end
    # ```
    def on_recv_stream_data(&block : RecvStreamDataProc) : self
      @recv_stream_data = block
      self
    end

    # Registers a handler invoked when the peer opens a new remote stream.
    #
    # ```
    # callbacks.on_stream_open do |conn, stream_id|
    #   puts "Peer opened stream #{stream_id}"
    # end
    # ```
    def on_stream_open(&block : StreamOpenProc) : self
      @stream_open = block
      self
    end

    # Registers a handler invoked when a stream is closed.
    #
    # ```
    # callbacks.on_stream_close do |conn, flags, stream_id, app_error_code, stream_user_data|
    #   puts "Stream #{stream_id} closed (error=#{app_error_code})"
    # end
    # ```
    def on_stream_close(&block : StreamCloseProc) : self
      @stream_close = block
      self
    end

    # Registers a handler invoked when a `RESET_STREAM` frame is received for a stream.
    #
    # ```
    # callbacks.on_stream_reset do |conn, stream_id, final_size, stream_user_data, app_error_code|
    #   puts "Stream #{stream_id} reset (error=#{app_error_code})"
    # end
    # ```
    def on_stream_reset(&block : StreamResetProc) : self
      @stream_reset = block
      self
    end

    # Registers a handler invoked when a `STOP_SENDING` frame is received for a stream.
    #
    # ```
    # callbacks.on_stream_stop_sending do |conn, stream_id, app_error_code, stream_user_data|
    #   puts "Peer requested stop_sending on stream #{stream_id}"
    # end
    # ```
    def on_stream_stop_sending(&block : StreamStopSendingProc) : self
      @stream_stop_sending = block
      self
    end

    # Registers a handler invoked when previously transmitted stream data is acknowledged.
    #
    # ```
    # callbacks.on_acked_stream_data do |conn, stream_id, offset, datalen, stream_user_data|
    #   puts "Acked #{datalen} bytes on stream #{stream_id} at offset #{offset}"
    # end
    # ```
    def on_acked_stream_data(&block : AckedStreamDataProc) : self
      @acked_stream_data = block
      self
    end

    # Registers a handler invoked when an unreliable QUIC `DATAGRAM` frame is received.
    #
    # ```
    # callbacks.on_recv_datagram do |conn, flags, data|
    #   puts "Received #{data.size}-byte datagram"
    # end
    # ```
    def on_recv_datagram(&block : RecvDatagramProc) : self
      @recv_datagram = block
      self
    end

    # Registers a handler invoked when a sent datagram is acknowledged.
    #
    # ```
    # callbacks.on_ack_datagram do |conn, dgram_id|
    #   puts "Datagram #{dgram_id} acknowledged"
    # end
    # ```
    def on_ack_datagram(&block : AckDatagramProc) : self
      @ack_datagram = block
      self
    end

    # Registers a handler invoked when a sent datagram is declared lost.
    #
    # ```
    # callbacks.on_lost_datagram do |conn, dgram_id|
    #   puts "Datagram #{dgram_id} lost"
    # end
    # ```
    def on_lost_datagram(&block : LostDatagramProc) : self
      @lost_datagram = block
      self
    end

    # Registers a custom random-bytes generator callback.
    #
    # ```
    # callbacks.on_rand do |dest, ctx, usage|
    #   Random::Secure.random_bytes(dest)
    # end
    # ```
    def on_rand(&block : RandProc) : self
      @rand = block
      self
    end

    # Registers a handler to supply a new Connection ID and stateless reset token.
    #
    # ```
    # callbacks.on_get_new_connection_id do |conn, cid, token, cidlen|
    #   Random::Secure.random_bytes(cid.data[0, cidlen.to_i])
    #   cid.datalen = cidlen
    #   Random::Secure.random_bytes(token[0, 16])
    #   0
    # end
    # ```
    def on_get_new_connection_id(&block : GetNewConnectionIdProc) : self
      @get_new_connection_id = block
      self
    end

    # Registers a handler invoked when a retired local Connection ID can be removed.
    #
    # ```
    # callbacks.on_remove_connection_id do |conn, cid|
    #   puts "Removed CID #{cid}"
    # end
    # ```
    def on_remove_connection_id(&block : RemoveConnectionIdProc) : self
      @remove_connection_id = block
      self
    end

    # Registers a handler invoked when the peer raises the local bidirectional stream limit.
    #
    # ```
    # callbacks.on_extend_max_local_streams_bidi do |conn, max_streams|
    #   puts "Can now open up to #{max_streams} bidi streams"
    # end
    # ```
    def on_extend_max_local_streams_bidi(&block : ExtendMaxStreamsProc) : self
      @extend_max_local_streams_bidi = block
      self
    end

    # Registers a handler invoked when the peer raises the local unidirectional stream limit.
    #
    # ```
    # callbacks.on_extend_max_local_streams_uni do |conn, max_streams|
    #   puts "Can now open up to #{max_streams} uni streams"
    # end
    # ```
    def on_extend_max_local_streams_uni(&block : ExtendMaxStreamsProc) : self
      @extend_max_local_streams_uni = block
      self
    end

    # Registers a handler invoked when the remote bidirectional stream limit is extended.
    #
    # ```
    # callbacks.on_extend_max_remote_streams_bidi do |conn, max_streams|
    #   puts "Remote bidi stream limit: #{max_streams}"
    # end
    # ```
    def on_extend_max_remote_streams_bidi(&block : ExtendMaxStreamsProc) : self
      @extend_max_remote_streams_bidi = block
      self
    end

    # Registers a handler invoked when the remote unidirectional stream limit is extended.
    #
    # ```
    # callbacks.on_extend_max_remote_streams_uni do |conn, max_streams|
    #   puts "Remote uni stream limit: #{max_streams}"
    # end
    # ```
    def on_extend_max_remote_streams_uni(&block : ExtendMaxStreamsProc) : self
      @extend_max_remote_streams_uni = block
      self
    end

    # Registers a handler invoked when a stream's send flow control window is extended.
    #
    # ```
    # callbacks.on_extend_max_stream_data do |conn, stream_id, max_data, stream_user_data|
    #   puts "Stream #{stream_id} max data extended to #{max_data}"
    # end
    # ```
    def on_extend_max_stream_data(&block : ExtendMaxStreamDataProc) : self
      @extend_max_stream_data = block
      self
    end

    # Registers an optional handler invoked when path validation completes.
    #
    # ```
    # callbacks.on_path_validation do |conn, flags, path, old_path, res|
    #   puts "Path validation finished with result #{res}"
    # end
    # ```
    def on_path_validation(&block : PathValidationProc) : self
      @path_validation = block
      cb = @callbacks.value
      cb.path_validation = @@path_validation_cb.pointer.as(Void*)
      @callbacks.value = cb
      self
    end

    # Registers an optional handler invoked when path validation begins.
    #
    # ```
    # callbacks.on_begin_path_validation do |conn, path, old_path|
    #   puts "Starting path validation"
    # end
    # ```
    def on_begin_path_validation(&block : BeginPathValidationProc) : self
      @begin_path_validation = block
      cb = @callbacks.value
      cb.begin_path_validation = @@begin_path_validation_cb.pointer.as(Void*)
      @callbacks.value = cb
      self
    end

    # Registers an optional handler invoked when a Destination Connection ID changes status.
    #
    # ```
    # callbacks.on_dcid_status do |conn, status_type, seq, cid, token|
    #   puts "DCID seq=#{seq} cid=#{cid} status=#{status_type}"
    # end
    # ```
    def on_dcid_status(&block : DcidStatusProc) : self
      @dcid_status = block
      cb = @callbacks.value
      cb.dcid_status = @@dcid_status_cb.pointer.as(Void*)
      @callbacks.value = cb
      self
    end

    # Registers an optional handler invoked when a `NEW_TOKEN` frame is received (client).
    #
    # ```
    # callbacks.on_recv_new_token do |conn, token|
    #   puts "Received #{token.size}-byte address validation token"
    # end
    # ```
    def on_recv_new_token(&block : RecvNewTokenProc) : self
      @recv_new_token = block
      cb = @callbacks.value
      cb.recv_new_token = @@recv_new_token_cb.pointer.as(Void*)
      @callbacks.value = cb
      self
    end

    # Registers an optional handler invoked when a Version Negotiation packet is received.
    #
    # ```
    # callbacks.on_recv_version_negotiation do |conn, hd, sv, nsv|
    #   puts "Received version negotiation with #{nsv} versions"
    # end
    # ```
    def on_recv_version_negotiation(&block : RecvVersionNegotiationProc) : self
      @recv_version_negotiation = block
      cb = @callbacks.value
      cb.recv_version_negotiation = @@recv_version_negotiation_cb.pointer.as(Void*)
      @callbacks.value = cb
      self
    end

    # Registers an optional handler invoked when a Stateless Reset packet is received.
    #
    # ```
    # callbacks.on_recv_stateless_reset do |conn, sr|
    #   puts "Received stateless reset"
    # end
    # ```
    def on_recv_stateless_reset(&block : RecvStatelessResetProc) : self
      @recv_stateless_reset = block
      cb = @callbacks.value
      cb.recv_stateless_reset = @@recv_stateless_reset_cb.pointer.as(Void*)
      @callbacks.value = cb
      self
    end

    # Registers an optional handler invoked when a new RX packet protection key is installed.
    #
    # ```
    # callbacks.on_recv_rx_key do |conn, level, crypto_ctx|
    #   puts "Installed RX key for level #{level}"
    # end
    # ```
    def on_recv_rx_key(&block : RecvRxKeyProc) : self
      @recv_rx_key = block
      cb = @callbacks.value
      cb.recv_rx_key = @@recv_rx_key_cb.pointer.as(Void*)
      @callbacks.value = cb
      self
    end

    # Registers an optional handler invoked when a new TX packet protection key is installed.
    #
    # ```
    # callbacks.on_recv_tx_key do |conn, level, crypto_ctx|
    #   puts "Installed TX key for level #{level}"
    # end
    # ```
    def on_recv_tx_key(&block : RecvTxKeyProc) : self
      @recv_tx_key = block
      cb = @callbacks.value
      cb.recv_tx_key = @@recv_tx_key_cb.pointer.as(Void*)
      @callbacks.value = cb
      self
    end

    # Registers an optional handler invoked to select a server preferred address (client).
    #
    # ```
    # callbacks.on_select_preferred_addr do |conn, dest, ipv4, ipv6|
    #   puts "Selecting preferred address"
    # end
    # ```
    def on_select_preferred_addr(&block : SelectPreferredAddrProc) : self
      @select_preferred_addr = block
      cb = @callbacks.value
      cb.select_preferred_addr = @@select_preferred_addr_cb.pointer.as(Void*)
      @callbacks.value = cb
      self
    end

    # Registers an optional handler invoked when the server rejects 0-RTT early data.
    #
    # ```
    # callbacks.on_tls_early_data_rejected do |conn|
    #   puts "Early data rejected; resending requests"
    # end
    # ```
    def on_tls_early_data_rejected(&block : TlsEarlyDataRejectedProc) : self
      @tls_early_data_rejected = block
      cb = @callbacks.value
      cb.tls_early_data_rejected = @@tls_early_data_rejected_cb.pointer.as(Void*)
      @callbacks.value = cb
      self
    end

    # Validates that required callbacks (such as `on_recv_stream_data`) are registered.
    #
    # Raises `ArgumentError` if a required callback is missing.
    #
    # ```
    # callbacks.validate!
    # ```
    def validate!
      raise ArgumentError.new("recv_stream_data callback is required") unless @recv_stream_data
    end

    # Returns a pointer to the underlying `LibNgtcp2::Callbacks` struct for FFI integration.
    #
    # ```
    # raw_ptr = callbacks.to_unsafe
    # ```
    def to_unsafe : Pointer(LibNgtcp2::Callbacks)
      @callbacks
    end

    # Returns the `Role` (`Client` or `Server`) this `Callbacks` instance was created for.
    #
    # ```
    # callbacks.role # => Ngtcp2::Callbacks::Role::Client
    # ```
    getter role : Role

    # === Crypto callback direct references ===
    # Direct references to LibCryptoOssl callback functions (no wrapper Procs needed!)

    # === Static dispatch procs ===
    # These are class-level procs that ngtcp2 calls, which unbox the
    # Callbacks instance from user_data and dispatch to instance procs.

    @@handshake_completed_cb = ->(conn : Pointer(LibNgtcp2::Conn), user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@handshake_completed.call(connection)
      end
    }

    @@recv_stream_data_cb = ->(conn : Pointer(LibNgtcp2::Conn), flags : UInt32, stream_id : Int64, offset : UInt64, data : UInt8*, datalen : LibC::SizeT, user_data : Void*, stream_user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        if proc = callbacks.@recv_stream_data
          connection = wrap_connection(conn)
          len = datalen.to_i
          bytes = Bytes.new(len)
          bytes.copy_from(data, len) if len > 0
          proc.call(connection, flags, stream_id, offset, bytes, stream_user_data)
        end
      end
    }

    @@stream_close_cb = ->(conn : Pointer(LibNgtcp2::Conn), flags : UInt32, stream_id : Int64, app_error_code : UInt64, user_data : Void*, stream_user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@stream_close.call(connection, flags, stream_id, app_error_code, stream_user_data)
      end
    }

    @@acked_stream_data_offset_cb = ->(conn : Pointer(LibNgtcp2::Conn), stream_id : Int64, offset : UInt64, datalen : UInt64, user_data : Void*, stream_user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@acked_stream_data.call(connection, stream_id, offset, datalen, stream_user_data)
      end
    }

    @@rand_cb = ->(dest : UInt8*, destlen : LibC::SizeT, _ctx : Pointer(Void), _usage : Int32) : Int32 {
      # rand callback doesn't have user_data, use static default implementation
      begin
        Random::Secure.random_bytes(Bytes.new(dest, destlen.to_i))
        0
      rescue ex
        Log.error(exception: ex) { "rand callback failed" }
        -1
      end
    }

    @@get_new_connection_id_cb = ->(conn : Pointer(LibNgtcp2::Conn), cid : Pointer(LibNgtcp2::CID), token : UInt8*, cidlen : LibC::SizeT, user_data : Void*) : Int32 {
      dispatch_to_with_result(user_data) do |callbacks|
        connection = wrap_connection(conn)
        cid_wrapper = ConnectionID.from_pointer(cid)
        token_bytes = Bytes.new(token, 16)
        result = callbacks.@get_new_connection_id.call(connection, cid_wrapper, token_bytes, cidlen)
        # Write back the modified CID to the original pointer
        cid.value = cid_wrapper.to_unsafe.value
        result
      end
    }

    @@extend_max_local_streams_bidi_cb = ->(conn : Pointer(LibNgtcp2::Conn), max_streams : UInt64, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@extend_max_local_streams_bidi.call(connection, max_streams)
      end
    }

    @@extend_max_local_streams_uni_cb = ->(conn : Pointer(LibNgtcp2::Conn), max_streams : UInt64, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@extend_max_local_streams_uni.call(connection, max_streams)
      end
    }

    @@extend_max_remote_streams_bidi_cb = ->(conn : Pointer(LibNgtcp2::Conn), max_streams : UInt64, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@extend_max_remote_streams_bidi.call(connection, max_streams)
      end
    }

    @@extend_max_remote_streams_uni_cb = ->(conn : Pointer(LibNgtcp2::Conn), max_streams : UInt64, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@extend_max_remote_streams_uni.call(connection, max_streams)
      end
    }

    @@extend_max_stream_data_cb = ->(conn : Pointer(LibNgtcp2::Conn), stream_id : Int64, max_data : UInt64, user_data : Void*, stream_user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@extend_max_stream_data.call(connection, stream_id, max_data, stream_user_data)
      end
    }

    @@handshake_confirmed_cb = ->(conn : Pointer(LibNgtcp2::Conn), user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@handshake_confirmed.call(connection)
      end
    }

    @@stream_open_cb = ->(conn : Pointer(LibNgtcp2::Conn), stream_id : Int64, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@stream_open.call(connection, stream_id)
      end
    }

    @@stream_reset_cb = ->(conn : Pointer(LibNgtcp2::Conn), stream_id : Int64, final_size : UInt64, user_data : Void*, stream_user_data : Void*, app_error_code : UInt64) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@stream_reset.call(connection, stream_id, final_size, stream_user_data, app_error_code)
      end
    }

    @@stream_stop_sending_cb = ->(conn : Pointer(LibNgtcp2::Conn), stream_id : Int64, app_error_code : UInt64, user_data : Void*, stream_user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@stream_stop_sending.call(connection, stream_id, app_error_code, stream_user_data)
      end
    }

    @@recv_datagram_cb = ->(conn : Pointer(LibNgtcp2::Conn), flags : UInt32, data : UInt8*, datalen : LibC::SizeT, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        len = datalen.to_i
        bytes = Bytes.new(len)
        bytes.copy_from(data, len) if len > 0
        callbacks.@recv_datagram.call(connection, flags, bytes)
      end
    }

    @@ack_datagram_cb = ->(conn : Pointer(LibNgtcp2::Conn), dgram_id : UInt64, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@ack_datagram.call(connection, dgram_id)
      end
    }

    @@lost_datagram_cb = ->(conn : Pointer(LibNgtcp2::Conn), dgram_id : UInt64, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        callbacks.@lost_datagram.call(connection, dgram_id)
      end
    }

    @@remove_connection_id_cb = ->(conn : Pointer(LibNgtcp2::Conn), cid : Pointer(LibNgtcp2::CID), user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        connection = wrap_connection(conn)
        cid_wrapper = ConnectionID.from_pointer(cid)
        callbacks.@remove_connection_id.call(connection, cid_wrapper)
      end
    }

    @@path_validation_cb = ->(conn : Pointer(LibNgtcp2::Conn), flags : UInt32, path : Pointer(LibNgtcp2::Path), old_path : Pointer(LibNgtcp2::Path), res : Int32, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        if proc = callbacks.@path_validation
          connection = wrap_connection(conn)
          proc.call(connection, flags, path, old_path, res)
        end
      end
    }

    @@begin_path_validation_cb = ->(conn : Pointer(LibNgtcp2::Conn), path : Pointer(LibNgtcp2::Path), old_path : Pointer(LibNgtcp2::Path), user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        if proc = callbacks.@begin_path_validation
          connection = wrap_connection(conn)
          proc.call(connection, path, old_path)
        end
      end
    }

    @@dcid_status_cb = ->(conn : Pointer(LibNgtcp2::Conn), status_type : Int32, seq : UInt64, cid : Pointer(LibNgtcp2::CID), token : UInt8*, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        if proc = callbacks.@dcid_status
          connection = wrap_connection(conn)
          cid_wrapper = ConnectionID.from_pointer(cid)
          token_bytes = Bytes.new(token, 16)
          proc.call(connection, status_type, seq, cid_wrapper, token_bytes)
        end
      end
    }

    @@recv_new_token_cb = ->(conn : Pointer(LibNgtcp2::Conn), token : UInt8*, tokenlen : LibC::SizeT, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        if proc = callbacks.@recv_new_token
          connection = wrap_connection(conn)
          len = tokenlen.to_i
          token_bytes = Bytes.new(len)
          token_bytes.copy_from(token, len) if len > 0
          proc.call(connection, token_bytes)
        end
      end
    }

    @@recv_version_negotiation_cb = ->(conn : Pointer(LibNgtcp2::Conn), hd : Pointer(LibNgtcp2::PktHd), sv : UInt32*, nsv : LibC::SizeT, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        if proc = callbacks.@recv_version_negotiation
          connection = wrap_connection(conn)
          proc.call(connection, hd.value, sv, nsv)
        end
      end
    }

    @@recv_stateless_reset_cb = ->(conn : Pointer(LibNgtcp2::Conn), sr : Pointer(LibNgtcp2::PktStatelessReset), user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        if proc = callbacks.@recv_stateless_reset
          connection = wrap_connection(conn)
          proc.call(connection, sr.value)
        end
      end
    }

    @@recv_rx_key_cb = ->(conn : Pointer(LibNgtcp2::Conn), level : Int32, crypto_ctx : Void*, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        if proc = callbacks.@recv_rx_key
          connection = wrap_connection(conn)
          proc.call(connection, level, crypto_ctx)
        end
      end
    }

    @@recv_tx_key_cb = ->(conn : Pointer(LibNgtcp2::Conn), level : Int32, crypto_ctx : Void*, user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        if proc = callbacks.@recv_tx_key
          connection = wrap_connection(conn)
          proc.call(connection, level, crypto_ctx)
        end
      end
    }

    @@select_preferred_addr_cb = ->(conn : Pointer(LibNgtcp2::Conn), dest : Pointer(LibNgtcp2::Path), ipv4 : Pointer(LibNgtcp2::Addr), ipv6 : Pointer(LibNgtcp2::Addr), user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        if proc = callbacks.@select_preferred_addr
          connection = wrap_connection(conn)
          proc.call(connection, dest, ipv4, ipv6)
        end
      end
    }

    @@tls_early_data_rejected_cb = ->(conn : Pointer(LibNgtcp2::Conn), user_data : Void*) : Int32 {
      dispatch_to(user_data) do |callbacks|
        if proc = callbacks.@tls_early_data_rejected
          connection = wrap_connection(conn)
          proc.call(connection)
        end
      end
    }

    # === Helper Methods ===

    # Wrap raw connection pointer in Crystal-friendly type
    private def self.wrap_connection(conn : Pointer(LibNgtcp2::Conn)) : Connection
      Connection.from_handle(conn.as(Pointer(Void)))
    end

    # Dispatch helper for void-returning callbacks
    private def self.dispatch_to(user_data : Void*, &block : Callbacks ->) : Int32
      return 0 unless user_data
      begin
        callbacks = Memory.unbox(Callbacks, user_data)
        return 0 unless callbacks
        block.call(callbacks)
        0
      rescue ex
        Log.error(exception: ex) { "callback dispatch failed" }
        -1
      end
    end

    # Dispatch helper for int-returning callbacks
    private def self.dispatch_to_with_result(user_data : Void*, &block : Callbacks -> Int32) : Int32
      return 0 unless user_data
      begin
        callbacks = Memory.unbox(Callbacks, user_data)
        return 0 unless callbacks
        block.call(callbacks)
      rescue ex
        Log.error(exception: ex) { "callback dispatch failed" }
        -1
      end
    end

    # === Callback Setup ===

    private def normalize_role(role : Role) : Role
      role
    end

    private def normalize_role(role : Symbol) : Role
      case role
      when :client then Role::Client
      when :server then Role::Server
      else              raise ArgumentError.new("Invalid role: #{role}")
      end
    end

    private def build_callbacks : Pointer(LibNgtcp2::Callbacks)
      # Allocate with Crystal GC memory
      callbacks_ptr = Pointer(LibNgtcp2::Callbacks).malloc(1)
      # Initialize struct (zeros all pointer fields)
      callbacks_ptr.value = LibNgtcp2::Callbacks.new

      apply_role_specific_crypto(callbacks_ptr)
      apply_common_crypto(callbacks_ptr)
      apply_application_callbacks(callbacks_ptr)
      apply_flow_control_callbacks(callbacks_ptr)

      callbacks_ptr
    end

    private def apply_role_specific_crypto(callbacks : Pointer(LibNgtcp2::Callbacks))
      cb = callbacks.value
      case @role
      when .client?
        cb.client_initial = ->LibCryptoOssl.ngtcp2_crypto_client_initial_cb(Pointer(LibNgtcp2::Conn), Void*).pointer.as(Void*)
        cb.recv_retry = ->LibCryptoOssl.ngtcp2_crypto_recv_retry_cb(Pointer(LibNgtcp2::Conn), Pointer(Void), Void*).pointer.as(Void*)
      when .server?
        cb.recv_client_initial = ->LibCryptoOssl.ngtcp2_crypto_recv_client_initial_cb(Pointer(LibNgtcp2::Conn), Pointer(LibNgtcp2::CID), Void*).pointer.as(Void*)
      end
      callbacks.value = cb
    end

    private def apply_common_crypto(callbacks : Pointer(LibNgtcp2::Callbacks))
      cb = callbacks.value
      cb.recv_crypto_data = ->LibCryptoOssl.ngtcp2_crypto_recv_crypto_data_cb(Pointer(LibNgtcp2::Conn), Int32, UInt64, UInt8*, LibC::SizeT, Void*).pointer.as(Void*)
      cb.encrypt = ->LibCryptoOssl.ngtcp2_crypto_encrypt_cb(UInt8*, Pointer(Void), Pointer(Void), UInt8*, LibC::SizeT, UInt8*, LibC::SizeT, UInt8*, LibC::SizeT).pointer.as(Void*)
      cb.decrypt = ->LibCryptoOssl.ngtcp2_crypto_decrypt_cb(UInt8*, Pointer(Void), Pointer(Void), UInt8*, LibC::SizeT, UInt8*, LibC::SizeT, UInt8*, LibC::SizeT).pointer.as(Void*)
      cb.hp_mask = ->LibCryptoOssl.ngtcp2_crypto_hp_mask_cb(UInt8*, Pointer(Void), Pointer(Void), UInt8*).pointer.as(Void*)
      cb.update_key = ->LibCryptoOssl.ngtcp2_crypto_update_key_cb(Pointer(LibNgtcp2::Conn), UInt8*, UInt8*, Pointer(Void), UInt8*, Pointer(Void), UInt8*, UInt8*, UInt8*, LibC::SizeT, Void*).pointer.as(Void*)
      cb.delete_crypto_aead_ctx = ->LibCryptoOssl.ngtcp2_crypto_delete_crypto_aead_ctx_cb(Pointer(LibNgtcp2::Conn), Pointer(Void), Void*).pointer.as(Void*)
      cb.delete_crypto_cipher_ctx = ->LibCryptoOssl.ngtcp2_crypto_delete_crypto_cipher_ctx_cb(Pointer(LibNgtcp2::Conn), Pointer(Void), Void*).pointer.as(Void*)
      cb.get_path_challenge_data = ->LibCryptoOssl.ngtcp2_crypto_get_path_challenge_data_cb(Pointer(LibNgtcp2::Conn), UInt8*, Void*).pointer.as(Void*)
      cb.version_negotiation = ->LibCryptoOssl.ngtcp2_crypto_version_negotiation_cb(UInt32, UInt8*, UInt8*, Void*).pointer.as(Void*)
      callbacks.value = cb
    end

    private def apply_application_callbacks(callbacks : Pointer(LibNgtcp2::Callbacks))
      cb = callbacks.value
      cb.rand = @@rand_cb.pointer.as(Void*)
      cb.get_new_connection_id = @@get_new_connection_id_cb.pointer.as(Void*)
      cb.remove_connection_id = @@remove_connection_id_cb.pointer.as(Void*)
      cb.handshake_completed = @@handshake_completed_cb.pointer.as(Void*)
      cb.handshake_confirmed = @@handshake_confirmed_cb.pointer.as(Void*)
      cb.recv_stream_data = @@recv_stream_data_cb.pointer.as(Void*)
      cb.stream_open = @@stream_open_cb.pointer.as(Void*)
      cb.stream_close = @@stream_close_cb.pointer.as(Void*)
      cb.stream_reset = @@stream_reset_cb.pointer.as(Void*)
      cb.stream_stop_sending = @@stream_stop_sending_cb.pointer.as(Void*)
      cb.acked_stream_data_offset = @@acked_stream_data_offset_cb.pointer.as(Void*)
      cb.recv_datagram = @@recv_datagram_cb.pointer.as(Void*)
      cb.ack_datagram = @@ack_datagram_cb.pointer.as(Void*)
      cb.lost_datagram = @@lost_datagram_cb.pointer.as(Void*)

      # Optional callbacks - only set if provided
      cb.path_validation = optional_callback(@@path_validation_cb, @path_validation)
      cb.begin_path_validation = optional_callback(@@begin_path_validation_cb, @begin_path_validation)
      cb.dcid_status = optional_callback(@@dcid_status_cb, @dcid_status)
      cb.recv_new_token = optional_callback(@@recv_new_token_cb, @recv_new_token)
      cb.recv_version_negotiation = optional_callback(@@recv_version_negotiation_cb, @recv_version_negotiation)
      cb.recv_stateless_reset = optional_callback(@@recv_stateless_reset_cb, @recv_stateless_reset)
      cb.recv_rx_key = optional_callback(@@recv_rx_key_cb, @recv_rx_key)
      cb.recv_tx_key = optional_callback(@@recv_tx_key_cb, @recv_tx_key)
      cb.select_preferred_addr = optional_callback(@@select_preferred_addr_cb, @select_preferred_addr)
      cb.tls_early_data_rejected = optional_callback(@@tls_early_data_rejected_cb, @tls_early_data_rejected)

      callbacks.value = cb
    end

    private def optional_callback(proc_box, enabled)
      enabled ? proc_box.pointer.as(Void*) : Pointer(Void).null
    end

    private def apply_flow_control_callbacks(callbacks : Pointer(LibNgtcp2::Callbacks))
      cb = callbacks.value
      cb.extend_max_local_streams_bidi = @@extend_max_local_streams_bidi_cb.pointer.as(Void*)
      cb.extend_max_local_streams_uni = @@extend_max_local_streams_uni_cb.pointer.as(Void*)
      cb.extend_max_remote_streams_bidi = @@extend_max_remote_streams_bidi_cb.pointer.as(Void*)
      cb.extend_max_remote_streams_uni = @@extend_max_remote_streams_uni_cb.pointer.as(Void*)
      cb.extend_max_stream_data = @@extend_max_stream_data_cb.pointer.as(Void*)
      callbacks.value = cb
    end
  end
end
