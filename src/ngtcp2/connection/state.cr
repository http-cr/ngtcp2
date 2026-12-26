module Ngtcp2
  class Connection
    @local_close : CloseInfo?
    @handshake_confirmed = false

    # Whether the handshake is complete. See `Callbacks#on_handshake_completed`.
    def handshake_completed? : Bool
      LibNgtcp2.conn_get_handshake_completed(conn) != 0
    end

    # :nodoc:
    def confirm_handshake : Nil
      @handshake_confirmed = true
      @callbacks.handshake_confirmed.try &.call(self)
    end

    # Whether this side closed the connection. See `#write_close`.
    def closing? : Bool
      LibNgtcp2.conn_in_closing_period(conn) != 0
    end

    # Whether the peer closed the connection, or reset it. Nothing may be sent any
    # more, and the connection should be destroyed after three times `#pto`.
    def draining? : Bool
      LibNgtcp2.conn_in_draining_period(conn) != 0
    end

    # For clients: whether the server sent a Retry packet.
    def after_retry? : Bool
      LibNgtcp2.conn_after_retry(conn) != 0
    end

    # What `#write_close` sent first, with the reason as far as it was sent. Nil if it did not send anything.
    def local_close : CloseInfo?
      @local_close
    end

    # What the peer's CONNECTION_CLOSE said. Nil unless it sent one.
    def remote_close : CloseInfo?
      return if !draining? || stateless_reset?
      CloseInfo.from(LibNgtcp2.conn_get_ccerr(conn))
    end

    # The version negotiated. Nil until it is known.
    def version : UInt32?
      version = LibNgtcp2.conn_get_negotiated_version(conn)
      version unless version == 0
    end

    # A snapshot of round-trip times, congestion control and traffic counters.
    def stats : Stats
      native = LibNgtcp2::ConnInfo.new
      LibNgtcp2.conn_get_conn_info(conn, LibNgtcp2::CONN_INFO_VERSION, pointerof(native))
      Stats.new(native)
    end

    # The transport parameters in use on this side.
    def local_transport_params : TransportParams
      TransportParams.new(LibNgtcp2.conn_get_local_transport_params(conn).value)
    end

    # The transport parameters of the peer. Nil until they arrive. Before the
    # handshake is complete they are those remembered for early data, or not
    # authenticated.
    def remote_transport_params : TransportParams?
      params = LibNgtcp2.conn_get_remote_transport_params(conn)
      TransportParams.new(params.value) unless params.null?
    end

    # Derives *size* bytes of secret keying material for another purpose from the handshake
    # (RFC 8446 section 7.5). Both sides get the same for the same arguments. *label* has to be
    # registered, or begin with "EXPERIMENTAL".
    #
    # Raises `InvalidStateError` before the handshake is complete.
    def export_keying_material(label : String, context : Bytes = Bytes.empty, *, size : Int32) : Bytes
      conn
      raise ArgumentError.new("Negative size") if size < 0
      raise InvalidStateError.new("The handshake is not complete") unless handshake_completed?
      material = Bytes.new(size)
      return material if size == 0
      status = LibOpenSSLExt.export_keying_material(@native.ssl, material, size, label, label.bytesize, context, context.size, 1)
      raise ArgumentError.new("Cannot derive #{size} bytes of keying material") unless status == 1
      material
    end

    # Switches to new keys. This happens by itself before the old ones wear out.
    #
    # Raises `LibraryError` with `ErrorCode::InvalidState` if the handshake is not
    # confirmed or the last update is too recent.
    def initiate_key_update(timestamp : UInt64 = Ngtcp2.timestamp) : Nil
      status = call(exclusive: true) { |conn| LibNgtcp2.conn_initiate_key_update(conn, advance(timestamp)) }
      check(status) if status
    end

    # For servers: sends the client a token for its next connection. See
    # `TokenSecret#address_token`.
    def submit_new_token(token : Bytes) : Nil
      raise InvalidStateError.new("Only servers send tokens") unless server?
      raise ArgumentError.new("Empty token") if token.empty?
      status = call { |conn| LibNgtcp2.conn_submit_new_token(conn, token, token.size) }
      check(status) if status
    end
  end
end
