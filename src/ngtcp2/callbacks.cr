module Ngtcp2
  # The callbacks of a `Connection`. All are optional, and a `Callbacks` can be
  # shared by any number of connections, whose first argument tells them apart.
  # Trailing block arguments can be left out.
  #
  # ```
  # callbacks = Ngtcp2::Callbacks.new
  # callbacks.on_stream_data do |connection, stream_id, data, fin|
  #   connection.extend_max_stream_offset(stream_id, data.size)
  #   connection.extend_max_offset(data.size)
  # end
  # ```
  #
  # Callbacks run inside of the method of the connection that caused the event,
  # on its fiber. They may open and shut down streams, extend limits and query
  # the connection, but not read or write packets, handle expiry or migrate; the
  # latter raise `InvalidStateError`. `Connection#destroy` may be called and takes
  # effect when the method returns. If a callback raises, the method raises
  # `CallbackError`, and the connection can only be closed.
  #
  # Callbacks should not block or switch fibers in other ways. With parallel
  # execution contexts the fiber could go on in another thread, which C code that
  # is in the middle of something does not expect.
  #
  # Setting a callback again replaces it. Callbacks have to be set before a
  # connection is created.
  class Callbacks
    private macro event(name, *arguments, returns = Nil)
      @{{ name }} : ({{ arguments.splat }} -> {{ returns }})?

      def on_{{ name }}(&block : {{ arguments.splat }} -> {{ returns }}) : self
        @{{ name }} = block
        self
      end

      # :nodoc:
      getter {{ name }}
    end

    # The handshake is complete. The peer's transport parameters, `#alpn` and
    # certificate are known.
    event handshake_completed, Connection

    # The handshake is confirmed: 0-RTT and handshake keys are gone, and a client
    # may migrate. For servers this is right after `#on_handshake_completed`.
    event handshake_confirmed, Connection

    # The peer opened the stream.
    #
    # Block arguments: connection, stream ID.
    event stream_open, Connection, Int64

    # The next bytes of a stream arrived.
    #
    # Block arguments: connection, stream ID, data, whether this is the end of
    # the stream, offset of the data, whether it is early data (0-RTT), which
    # could be a replay.
    #
    # The data is a view that is valid only during the callback. It can be empty
    # at the end of the stream. The peer can only send more when
    # `Connection#extend_max_stream_offset` and `Connection#extend_max_offset` are
    # called for the data consumed.
    event stream_data, Connection, Int64, Bytes, Bool, UInt64, Bool

    # The peer acknowledged the next bytes of a stream. The connection no longer
    # refers to them.
    #
    # Block arguments: connection, stream ID, offset, size. The size is zero if
    # just the end of the stream was acknowledged.
    event stream_data_acked, Connection, Int64, UInt64, UInt64

    # The stream is closed: both sides are done with it. This is always the last
    # event of a stream.
    #
    # Block arguments: connection, stream ID, the error code with which the
    # receiving side was closed, that of the sending side. They are nil if the
    # side was not closed by an error, and come from either endpoint.
    event stream_close, Connection, Int64, UInt64?, UInt64?

    # The peer gave up sending on the stream (RESET_STREAM).
    #
    # Block arguments: connection, stream ID, final size, error code.
    event stream_reset, Connection, Int64, UInt64, UInt64

    # The peer does not want to receive any more of the stream (STOP_SENDING).
    # ngtcp2 resets it with the same error code.
    #
    # Block arguments: connection, stream ID, error code.
    event stop_sending, Connection, Int64, UInt64

    # More bidirectional streams can be opened.
    #
    # Block arguments: connection, the total number that can be opened.
    event extend_max_local_streams_bidi, Connection, UInt64

    # More unidirectional streams can be opened.
    #
    # Block arguments: connection, the total number that can be opened.
    event extend_max_local_streams_uni, Connection, UInt64

    # More can be sent on a stream.
    #
    # Block arguments: connection, stream ID, the total size that can be sent.
    event extend_max_stream_data, Connection, Int64, UInt64

    # More can be sent on all streams together.
    #
    # Block arguments: connection, the total size that can be sent.
    event extend_max_data, Connection, UInt64

    # A datagram arrived.
    #
    # Block arguments: connection, data, whether it is early data (0-RTT). The
    # data is a view that is valid only during the callback.
    event datagram, Connection, Bytes, Bool

    # A datagram was acknowledged.
    #
    # Block arguments: connection, the ID given to `Connection#write_datagram`.
    event datagram_acked, Connection, UInt64

    # A datagram was probably lost. It is not sent again.
    #
    # Block arguments: connection, the ID given to `Connection#write_datagram`.
    event datagram_lost, Connection, UInt64

    # The peer needs another connection ID. Without this callback a random one is
    # used, along with the stateless reset token derived from the `TokenSecret`
    # given to the connection, or else a random one. A server needs it to route
    # packets with the new connection ID.
    #
    # Block arguments: connection, the size the connection ID must have.
    event new_connection_id, Connection, Int32, returns: {ConnectionID, StatelessResetToken}

    # The peer no longer uses one of the connection IDs of this side.
    #
    # Block arguments: connection, connection ID.
    event connection_id_removed, Connection, ConnectionID

    # The connection started or stopped to use one of the peer's connection IDs.
    #
    # Block arguments: connection, status, sequence number, connection ID, and the
    # token with which the peer would reset it, if there is one.
    event connection_id_status, Connection, ConnectionIDStatus, UInt64, ConnectionID, StatelessResetToken?

    # The connection begins to check whether a path works.
    #
    # Block arguments: connection, path, the path returned to if it does not.
    event begin_path_validation, Connection, Path, Path?

    # The check of a path is over.
    #
    # Block arguments: connection, path, result, the path that was in use before
    # if the path is now in use.
    event path_validation, Connection, Path, PathValidationResult, Path?

    # For clients: the server prefers another address. Return the path to it to
    # migrate there after checking that it works, or nil to stay. Clients without
    # this callback stay.
    #
    # Block arguments: connection, address.
    event select_preferred_address, Connection, PreferredAddress, returns: Path?

    # For clients: the server sent a token that validates the client's address
    # when passed to the next `Connection.client`. Tokens of more than
    # `Connection::MAX_TOKEN_SIZE` bytes are ignored.
    #
    # Block arguments: connection, token.
    event new_token, Connection, Bytes

    # For clients: the server does not speak the version of the connection.
    #
    # Block arguments: connection, the versions the server speaks, and possibly
    # reserved ones; see `Ngtcp2.reserved_version?`. They are not authenticated.
    event version_negotiation, Connection, Array(UInt32)

    # The peer has lost the state of the connection, which is over.
    event stateless_reset, Connection

    # Packets of the given level can now be received.
    event rx_key, Connection, EncryptionLevel

    # Packets of the given level can now be sent. A server can send application
    # data as soon as it has `EncryptionLevel::OneRTT`, before the handshake is
    # complete; it does not know who the client is by then.
    event tx_key, Connection, EncryptionLevel

    # For clients: the server rejected the early data. All streams are gone, and
    # their stream IDs will be used again.
    event early_data_rejected, Connection

    # For clients: the server sent a ticket to resume the session with.
    #
    # Block arguments: connection, ticket.
    event session_ticket, Connection, SessionTicket

    # A piece of the qlog trace of the connection. The first one is written while
    # the connection is being constructed, and the last one when it is destroyed.
    #
    # Block arguments: connection, data, valid only during the callback, whether
    # this is the end. Connection methods cannot be used during the first or last
    # call (`InvalidStateError` / `DestroyedError`), though `Connection#destroy`
    # may be called and takes effect once construction finishes.
    event qlog, Connection, Bytes, Bool

    # A line of ngtcp2's debug log.
    #
    # Block arguments: connection, line.
    event log, Connection, String
  end
end
