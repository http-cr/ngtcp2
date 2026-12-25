module Ngtcp2
  class Connection
    # The path in use.
    def path : Path
      Path.from(LibNgtcp2.conn_get_path(conn))
    end

    # For clients: validates *path*, which starts at another local address, and
    # moves the connection to it if it works. The old path stays in use until
    # then. `Callbacks#on_path_validation` tells the result.
    #
    # Raises `LibraryError` if the handshake is not confirmed, the server forbids
    # migration, or there is no unused connection ID.
    def migrate(path : Path, timestamp : UInt64 = Ngtcp2.timestamp) : Nil
      migrate { |conn| LibNgtcp2.conn_initiate_migration(conn, path, advance(timestamp)) }
    end

    # Same as `#migrate`, but uses *path* right away, and validates it in the
    # meantime. For when the old path is known to be gone.
    def migrate_immediately(path : Path, timestamp : UInt64 = Ngtcp2.timestamp) : Nil
      migrate { |conn| LibNgtcp2.conn_initiate_immediate_migration(conn, path, advance(timestamp)) }
    end

    private def migrate(& : LibNgtcp2::Conn* -> Int32) : Nil
      raise InvalidStateError.new("Only clients can migrate") if server?
      status = call(exclusive: true) { |conn| yield conn }
      check(status) if status
    end

    # Changes the local address of the path in use, without validation. This is
    # for clients whose socket is bound to a wildcard address and learn the actual
    # one later.
    def local_address=(address : Socket::IPAddress)
      current = path
      addr = LibNgtcp2::Addr.new
      # Keeps the native address alive during the call.
      replacement = Path.new(address, current.remote)
      addr = replacement.to_unsafe.value.local
      call(exclusive: true) { |conn| LibNgtcp2.conn_set_local_addr(conn, pointerof(addr)) }
      @send_path = replacement
      address
    end

    # The connection IDs that packets for this connection can be addressed to. A
    # server that routes packets also needs
    # `#original_destination_connection_id`.
    def source_connection_ids : Array(ConnectionID)
      conn = self.conn
      cids = Array(LibNgtcp2::CID).new(LibNgtcp2.conn_get_scid(conn, nil)) { LibNgtcp2::CID.new }
      LibNgtcp2.conn_get_scid(conn, cids)
      cids.map { |cid| ConnectionID.new(cid) }
    end

    # The peer's connection ID in use.
    def destination_connection_id : ConnectionID
      ConnectionID.new(LibNgtcp2.conn_get_dcid(conn).value)
    end

    # The peer's connection IDs in use on any path, in no particular order, with the
    # tokens that the peer would reset them with.
    def active_destination_connection_ids : Array({ConnectionID, StatelessResetToken?})
      conn = self.conn
      ids = Array(LibNgtcp2::CidToken2).new(LibNgtcp2.conn_get_active_dcid(conn, nil)) { LibNgtcp2::CidToken2.new }
      LibNgtcp2.conn_get_active_dcid(conn, ids)
      ids.map do |id|
        token = StatelessResetToken.new(id.token.data) unless id.token_present == 0
        {ConnectionID.new(id.cid), token}
      end
    end

    # The connection ID the client made up for its first packet.
    def original_destination_connection_id : ConnectionID
      ConnectionID.new(LibNgtcp2.conn_get_client_initial_dcid(conn).value)
    end

    # The largest UDP payload that is known to work on the current path.
    def path_max_udp_payload_size : Int32
      LibNgtcp2.conn_get_path_max_tx_udp_payload_size(conn).to_i32
    end

    # :nodoc:
    def generate_connection_id(size : Int32) : {ConnectionID, StatelessResetToken}
      if callback = @callbacks.new_connection_id
        return callback.call(self, size)
      end
      id = ConnectionID.random(size)
      {id, @reset_secret.try(&.stateless_reset_token(id)) || StatelessResetToken.random}
    end
  end
end
