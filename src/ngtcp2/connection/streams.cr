module Ngtcp2
  class Connection
    # Opens a bidirectional stream and returns its ID. Raises `StreamLimitError`
    # if the peer does not allow another one, or not yet.
    def open_bidi_stream : Int64
      open_bidi_stream? || raise LibraryError.for(ErrorCode::StreamIDBlocked.value)
    end

    # Same as `#open_bidi_stream`, but returns nil instead of raising
    # `StreamLimitError`.
    def open_bidi_stream? : Int64?
      open_stream { |conn, id| LibNgtcp2.conn_open_bidi_stream(conn, id, nil) }
    end

    # Opens a unidirectional stream and returns its ID. Raises `StreamLimitError`
    # if the peer does not allow another one, or not yet.
    def open_uni_stream : Int64
      open_uni_stream? || raise LibraryError.for(ErrorCode::StreamIDBlocked.value)
    end

    # Same as `#open_uni_stream`, but returns nil instead of raising
    # `StreamLimitError`.
    def open_uni_stream? : Int64?
      open_stream { |conn, id| LibNgtcp2.conn_open_uni_stream(conn, id, nil) }
    end

    private def open_stream(& : LibNgtcp2::Conn*, Int64* -> Int32) : Int64?
      id = 0_i64
      status = call { |conn| yield conn, pointerof(id) }
      return if status == ErrorCode::StreamIDBlocked.value
      check(status) if status
      id
    end

    # Whether this side opened the stream, or could.
    def local_stream?(stream_id : Int64) : Bool
      LibNgtcp2.conn_is_local_stream(conn, stream_id) != 0
    end

    # Gives up sending (RESET_STREAM) and receiving (STOP_SENDING) on the stream.
    # Does nothing if the stream does not exist.
    def shutdown_stream(stream_id : Int64, error_code : UInt64) : Nil
      shutdown(error_code) { |conn| LibNgtcp2.conn_shutdown_stream(conn, 0, stream_id, error_code) }
    end

    # Gives up sending on the stream (RESET_STREAM). Data that was not
    # acknowledged may never arrive. Does nothing if the stream does not exist.
    #
    # The first *reliable_size* bytes of the stream do arrive (RESET_STREAM_AT). They must be
    # kept until they are acknowledged, as always. This needs a peer that allows it, see
    # `TransportParams#reset_stream_at?` of `#remote_transport_params`: else it raises
    # `LibraryError` with `ErrorCode::InvalidState`. It raises one with
    # `ErrorCode::InvalidArgument` if `#write_stream` has not taken that much yet.
    #
    # Can be called again to promise less, but not more. The first *error_code* counts.
    def shutdown_stream_write(stream_id : Int64, error_code : UInt64, *, reliable_size : Int = 0) : Nil
      reliable_size = Ngtcp2.varint(reliable_size, "reliable_size")
      shutdown(error_code) do |conn|
        {% if Link::RESET_STREAM_AT %}
          LibNgtcp2.conn_shutdown_stream_write_at(conn, 0, stream_id, error_code, reliable_size)
        {% else %}
          next ErrorCode::InvalidState.value if reliable_size > 0
          LibNgtcp2.conn_shutdown_stream_write(conn, 0, stream_id, error_code)
        {% end %}
      end
    end

    # Asks the peer to stop sending on the stream (STOP_SENDING). No more data of
    # it is reported. Does nothing if the stream does not exist.
    def shutdown_stream_read(stream_id : Int64, error_code : UInt64) : Nil
      shutdown(error_code) { |conn| LibNgtcp2.conn_shutdown_stream_read(conn, 0, stream_id, error_code) }
    end

    private def shutdown(error_code : UInt64, & : LibNgtcp2::Conn* -> Int32) : Nil
      Ngtcp2.varint(error_code, "error_code")
      status = call(coalescing: true) { |conn| yield conn }
      check(status) if status && status != ErrorCode::StreamNotFound.value
    end

    # Allows the peer to send *size* more bytes on the stream. Does nothing if the
    # stream does not exist any more.
    def extend_max_stream_offset(stream_id : Int64, size : Int) : Nil
      size = Ngtcp2.varint(size, "size")
      status = call { |conn| LibNgtcp2.conn_extend_max_stream_offset(conn, stream_id, size) }
      check(status) if status && status != ErrorCode::StreamNotFound.value
    end

    # Allows the peer to send *size* more bytes on all streams together. This
    # includes data of streams that were reset or shut down.
    def extend_max_offset(size : Int) : Nil
      size = Ngtcp2.varint(size, "size")
      call { |conn| LibNgtcp2.conn_extend_max_offset(conn, size) }
    end

    # Allows the peer to open *count* more bidirectional streams. Usually called
    # when one was closed.
    def extend_max_streams_bidi(count : Int) : Nil
      count = Ngtcp2.varint(count, "count")
      call { |conn| LibNgtcp2.conn_extend_max_streams_bidi(conn, count) }
    end

    # Allows the peer to open *count* more unidirectional streams.
    def extend_max_streams_uni(count : Int) : Nil
      count = Ngtcp2.varint(count, "count")
      call { |conn| LibNgtcp2.conn_extend_max_streams_uni(conn, count) }
    end

    # How many bidirectional streams can still be opened.
    def streams_bidi_left : UInt64
      LibNgtcp2.conn_get_streams_bidi_left(conn)
    end

    # How many unidirectional streams can still be opened.
    def streams_uni_left : UInt64
      LibNgtcp2.conn_get_streams_uni_left(conn)
    end

    # How many bytes the peer still accepts on all streams together.
    def max_data_left : UInt64
      LibNgtcp2.conn_get_max_data_left(conn)
    end

    # How many bytes the peer still accepts on the stream. Zero if it does not
    # exist.
    def max_stream_data_left(stream_id : Int64) : UInt64
      LibNgtcp2.conn_get_max_stream_data_left(conn, stream_id)
    end

    # How many bytes congestion control still allows to be in flight.
    def congestion_window_left : UInt64
      LibNgtcp2.conn_get_cwnd_left(conn)
    end

    # How many bytes of the stream's data the connection refers to, because they
    # were not acknowledged. See `#write_stream`.
    def unacknowledged_bytes(stream_id : Int64) : UInt64
      conn
      @send_queues[stream_id]?.try(&.bytesize) || 0_u64
    end

    # How many packets with data of the stream, or its end, were lost so far. What
    # was in them is sent again. Zero if the stream does not exist.
    #
    # An acknowledgement of the end of a stream is reported by
    # `Callbacks#on_stream_data_acked` like one of 0 bytes, unless it was lost and
    # then sent again together with data.
    def lost_stream_packets(stream_id : Int64) : UInt64
      LibNgtcp2.conn_get_stream_loss_count(conn, stream_id).to_u64
    end

    # How many bytes the peer has sent on the stream so far, as far as is known: including
    # those that were not reported because others before them are missing, or because of
    # `#shutdown_stream_read`. When `Callbacks#on_stream_close` is called, this is the final
    # size. 0 if the stream does not exist.
    #
    # Nil unless `Ngtcp2.reset_stream_at?`.
    def received_stream_bytes(stream_id : Int64) : UInt64?
      {% if Link::RESET_STREAM_AT %}
        LibNgtcp2.conn_get_stream_rx_last_offset(conn, stream_id)
      {% else %}
        conn
        nil
      {% end %}
    end

    # The size of the largest datagram that can be sent now. It grows with path
    # MTU discovery. Nil if the peer does not support datagrams, or that is not
    # known yet.
    def max_datagram_size : Int32?
      conn = self.conn
      remote = LibNgtcp2.conn_get_remote_transport_params(conn)
      return if remote.null?
      frame_limit = remote.value.max_datagram_frame_size.to_i64
      # Even an empty one needs a type and a length.
      return if frame_limit < 2
      # Short header with the longest packet number, and AEAD tag.
      overhead = 1 + LibNgtcp2.conn_get_dcid(conn).value.datalen.to_i64 + 4 + 16
      room = LibNgtcp2.conn_get_path_max_tx_udp_payload_size(conn).to_i64 - overhead
      room = Math.min(room, frame_limit)
      # Type and length of the frame.
      Math.max(room - (room - 2 < 64 ? 2 : room - 3 < 16_384 ? 3 : 5), 0).to_i32
    end

    # :nodoc:
    def release_stream_data(stream_id : Int64, offset : UInt64) : Nil
      @send_queues[stream_id]?.try &.ack(offset)
    end

    # :nodoc:
    def release_stream_data(stream_id : Int64) : Nil
      @send_queues.delete(stream_id)
    end

    # :nodoc:
    def release_all_stream_data : Nil
      @send_queues.clear
    end
  end
end
