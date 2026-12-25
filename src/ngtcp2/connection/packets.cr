module Ngtcp2
  class Connection
    # The most chunks `#write_stream` and `#write_datagram` take.
    MAX_CHUNKS = 16

    # How many bytes of a reason `#write_close` sends. Peers with ngtcp2 keep no
    # more.
    MAX_CLOSE_REASON = 1024
    # The same until the handshake is confirmed.
    MAX_EARLY_CLOSE_REASON = 256

    # Processes a received UDP payload, which arrived on *path* with the ECN
    # codepoint *ecn*. Nothing refers to *data* afterwards.
    #
    # Raises a `LibraryError` if the connection is over or failed; what to do is
    # up to `CloseInfo.for`.
    def read_packet(path : Path, data : Bytes, timestamp : UInt64 = Ngtcp2.timestamp, *, ecn : ECN = ECN::NotECT) : Nil
      info = LibNgtcp2::PktInfo.new
      info.ecn = ecn
      status = call(exclusive: true) do |conn|
        # OpenSSL takes errors left behind by others for its own.
        LibOpenSSLExt.err_clear_error
        LibNgtcp2.conn_read_pkt(conn, path, LibNgtcp2::PKT_INFO_VERSION, pointerof(info), data, data.size, advance(timestamp))
      end
      check(status) if status
    end

    # Writes a packet with whatever has to be sent other than new stream data and
    # datagrams, or completes a packet begun with *more*. *dest* needs at least
    # `MIN_UDP_PAYLOAD_SIZE` bytes, and should have
    # `Settings#max_tx_udp_payload_size`.
    #
    # A packet returned has to be sent along `#send_path`.
    def write_packet(dest : Bytes, timestamp : UInt64 = Ngtcp2.timestamp) : WriteResult
      write(dest, -1_i64, Tuple.new, 0_u32, timestamp)
    end

    # Writes a packet with *data*, or as much of it as fits, for the stream, and
    # whatever else has to be sent. `WriteResult#stream_bytes` tells how much
    # was taken; pass the rest next time.
    #
    # The data taken is not copied. **It must not be changed until**
    # `Callbacks#on_stream_data_acked` or `Callbacks#on_stream_close` says that
    # the peer has it. The connection keeps it from being garbage collected.
    #
    # *fin* ends the stream after *data*. It takes effect only when all of the
    # data was taken, which `WriteResult#fin?` tells.
    #
    # With *more*, a packet that has room left is not completed, and the status is
    # `WriteStatus::More`. Go on with more data, for this or other streams, in the
    # same *dest*, and complete it with `#write_packet`. Until then only writing,
    # shutting down streams and `#write_close` are allowed. *padding* fills up
    # the packet.
    #
    # The other statuses mean that nothing was taken. They do not complete an
    # incomplete packet.
    def write_stream(dest : Bytes, stream_id : Int64, data : Bytes, timestamp : UInt64 = Ngtcp2.timestamp,
                     *, fin : Bool = false, more : Bool = false, padding : Bool = false) : WriteResult
      write_stream(dest, stream_id, {data}, timestamp, fin: fin, more: more, padding: padding)
    end

    # Same as above, with the data in up to `MAX_CHUNKS` pieces.
    def write_stream(dest : Bytes, stream_id : Int64, data : Indexable(Bytes), timestamp : UInt64 = Ngtcp2.timestamp,
                     *, fin : Bool = false, more : Bool = false, padding : Bool = false) : WriteResult
      raise ArgumentError.new("Invalid stream ID: #{stream_id}") if stream_id < 0
      flags = 0_u32
      flags |= LibNgtcp2::WRITE_STREAM_FLAG_FIN if fin
      flags |= LibNgtcp2::WRITE_STREAM_FLAG_MORE if more
      flags |= LibNgtcp2::WRITE_STREAM_FLAG_PADDING if padding
      write(dest, stream_id, data, flags, timestamp)
    end

    # Writes a packet with an unreliable datagram (RFC 9221) of at most
    # `#max_datagram_size` bytes. *data* is copied. *id* is what
    # `Callbacks#on_datagram_acked` and `Callbacks#on_datagram_lost` are given.
    #
    # A packet without the datagram is written if other things have to be sent
    # first, so check `WriteResult#datagram_accepted?` and try again. See
    # `#write_stream` for *more* and *padding*.
    #
    # Raises `LibraryError` with `ErrorCode::InvalidState` if the peer does not
    # support datagrams, and with `ErrorCode::InvalidArgument` if it does not
    # accept such large ones. The connection remains usable.
    def write_datagram(dest : Bytes, data : Bytes, timestamp : UInt64 = Ngtcp2.timestamp,
                       *, id : UInt64 = 0_u64, more : Bool = false, padding : Bool = false) : WriteResult
      write_datagram(dest, {data}, timestamp, id: id, more: more, padding: padding)
    end

    # Same as above, with the data in up to `MAX_CHUNKS` pieces.
    def write_datagram(dest : Bytes, data : Indexable(Bytes), timestamp : UInt64 = Ngtcp2.timestamp,
                       *, id : UInt64 = 0_u64, more : Bool = false, padding : Bool = false) : WriteResult
      flags = 0_u32
      flags |= LibNgtcp2::WRITE_DATAGRAM_FLAG_MORE if more
      flags |= LibNgtcp2::WRITE_DATAGRAM_FLAG_PADDING if padding
      vectors, count, _ = vectors(data)
      accepted = 0
      status = call_writer(dest, timestamp) do |conn, now|
        LibNgtcp2.conn_writev_datagram(conn, out_path, LibNgtcp2::PKT_INFO_VERSION, pointerof(@packet_info),
          dest, dest.size, pointerof(accepted), flags, id, vectors, count, now)
      end
      result(dest, status, nil, false, accepted != 0)
    end

    private def write(dest : Bytes, stream_id : Int64, data : Indexable(Bytes), flags : UInt32, timestamp : UInt64) : WriteResult
      vectors, count, total = vectors(data)
      taken = LibC::SSizeT.new(-1)
      status = call_writer(dest, timestamp) do |conn, now|
        written = LibNgtcp2.conn_writev_stream(conn, out_path, LibNgtcp2::PKT_INFO_VERSION, pointerof(@packet_info),
          dest, dest.size, pointerof(taken), flags, stream_id, vectors, count, now)
        if taken > 0
          queue = @send_queues[stream_id] ||= SendQueue.new
          queue.push(data, taken.to_i32)
        end
        written
      end
      fin = flags & LibNgtcp2::WRITE_STREAM_FLAG_FIN != 0 && taken == total
      result(dest, status, taken >= 0 ? taken.to_i32 : nil, fin, false)
    end

    private def write(dest : Bytes, stream_id : Int64, data : Tuple(), flags : UInt32, timestamp : UInt64) : WriteResult
      status = call_writer(dest, timestamp) do |conn, now|
        LibNgtcp2.conn_writev_stream(conn, out_path, LibNgtcp2::PKT_INFO_VERSION, pointerof(@packet_info),
          dest, dest.size, nil, flags, stream_id, nil, 0, now)
      end
      result(dest, status, nil, false, false)
    end

    private def vectors(data : Indexable(Bytes)) : {StaticArray(LibNgtcp2::Vec, MAX_CHUNKS), Int32, Int64}
      raise ArgumentError.new("Too many chunks: #{data.size}") if data.size > MAX_CHUNKS
      vectors = uninitialized StaticArray(LibNgtcp2::Vec, MAX_CHUNKS)
      count, total = 0, 0_i64
      data.each do |chunk|
        next if chunk.empty?
        vector = LibNgtcp2::Vec.new
        vector.base = chunk.to_unsafe
        vector.len = chunk.size
        vectors[count] = vector
        count += 1
        total += chunk.size
      end
      {vectors, count, total}
    end

    private def out_path : LibNgtcp2::Path*
      pointerof(@packet_path).as(LibNgtcp2::Path*)
    end

    private def call_writer(dest : Bytes, timestamp : UInt64, & : LibNgtcp2::Conn*, UInt64 -> LibC::SSizeT) : LibC::SSizeT
      check_buffer(dest)
      if (incomplete = @coalescing) && (incomplete.to_unsafe != dest.to_unsafe || incomplete.size != dest.size)
        raise InvalidStateError.new("The current packet is in another buffer")
      end
      # A packet has only one timestamp.
      now = @coalescing ? @last_timestamp : advance(timestamp)
      status = call(exclusive: true, coalescing: true) do |conn|
        # The first packet of a client starts the TLS handshake.
        LibOpenSSLExt.err_clear_error if LibNgtcp2.conn_get_handshake_completed(conn) == 0
        yield conn, now
      end
      status || LibC::SSizeT.new(0)
    end

    private def result(dest : Bytes, status : LibC::SSizeT, stream_bytes : Int32?, fin : Bool, datagram : Bool) : WriteResult
      if status >= 0
        @coalescing = nil
        return WriteResult.new(WriteStatus::Idle, 0, stream_bytes, fin, datagram) if status == 0
        @send_path = Path.from(out_path) unless @send_path.same?(out_path)
        return WriteResult.new(WriteStatus::Packet, status.to_i32, stream_bytes, fin, datagram, @packet_info.ecn)
      end
      case status
      when ErrorCode::WriteMore.value
        @coalescing = dest
        WriteResult.new(WriteStatus::More, 0, stream_bytes, fin, datagram)
      when ErrorCode::StreamDataBlocked.value then WriteResult.new(WriteStatus::StreamDataBlocked)
      when ErrorCode::StreamShutWrite.value   then WriteResult.new(WriteStatus::StreamShutWrite)
      when ErrorCode::StreamNotFound.value    then WriteResult.new(WriteStatus::StreamNotFound)
      else
        # These two leave the connection, and an incomplete packet, as they were.
        @coalescing = nil unless status.in?(ErrorCode::InvalidArgument.value, ErrorCode::InvalidState.value)
        fail(status)
      end
    end

    private def check_buffer(dest : Bytes) : Nil
      return if dest.size >= MIN_UDP_PAYLOAD_SIZE
      raise ArgumentError.new("Buffer too small: #{dest.size} instead of #{MIN_UDP_PAYLOAD_SIZE} bytes")
    end

    # Writes the packet that closes the connection, and returns its size: 0 if
    # there is nothing to send, because the peer closed the connection, or was
    # never heard of, or nothing may be sent before more comes from a client whose
    # address is not validated.
    #
    # Afterwards `#closing?` is true, and `#read_packet` raises `ClosingError`.
    # Send the packet again from time to time when that happens, and destroy the
    # connection after three times `#pto`.
    #
    # Reasons should be short. They are cut off after `MAX_CLOSE_REASON` bytes, or
    # `MAX_EARLY_CLOSE_REASON` until the handshake is confirmed, when the close is
    # sent several times over with different keys. If there is no room even for that,
    # like before the address of a client is validated, they are left out.
    def write_close(dest : Bytes, info : CloseInfo, timestamp : UInt64 = Ngtcp2.timestamp) : Int32
      check_buffer(dest)
      unless info.type.transport? || info.type.application?
        raise ArgumentError.new("Cannot be sent to the peer: #{info.type}")
      end
      info = info.with_reason_limit(@handshake_confirmed ? MAX_CLOSE_REASON : MAX_EARLY_CLOSE_REASON)
      status = try_write_close(dest, info, timestamp)
      if status.in?(0, ErrorCode::NoBuffer.value) && !info.reason.empty?
        info = info.with_reason_limit(0)
        status = try_write_close(dest, info, timestamp)
      end
      return 0 unless status
      return 0 if status.in?(ErrorCode::InvalidState.value, ErrorCode::NoBuffer.value)
      check(status)
      if status > 0
        @local_close ||= info
        @send_path = Path.from(out_path) unless @send_path.same?(out_path)
      end
      status.to_i32
    end

    private def try_write_close(dest : Bytes, info : CloseInfo, timestamp : UInt64) : LibC::SSizeT?
      native = info.to_native
      status = call(exclusive: true, coalescing: true) do |conn|
        LibNgtcp2.conn_write_connection_close(conn, out_path, LibNgtcp2::PKT_INFO_VERSION, pointerof(@packet_info),
          dest, dest.size, pointerof(native), advance(timestamp))
      end
      @coalescing = nil
      status
    end

    # The path along which the last packet written has to be sent.
    def send_path : Path
      conn
      @send_path
    end

    # When `#handle_expiry` has to be called, in terms of `Ngtcp2.timestamp`. Nil
    # if there is no need to. It can be in the past, and changes with every
    # packet read or written.
    def expiry : UInt64?
      expiry = LibNgtcp2.conn_get_expiry(conn)
      expiry unless expiry == UInt64::MAX
    end

    # Handles the timers that are due. Write packets afterwards.
    #
    # Raises `IdleTimeoutError` or `HandshakeTimeoutError` if the connection is
    # over.
    def handle_expiry(timestamp : UInt64 = Ngtcp2.timestamp) : Nil
      status = call(exclusive: true) { |conn| LibNgtcp2.conn_handle_expiry(conn, advance(timestamp)) }
      check(status) if status
    end

    # The probe timeout: roughly how long the peer may take to answer.
    def pto : Time::Span
      Ngtcp2.span(LibNgtcp2.conn_get_pto(conn))
    end

    # Sends a PING after not receiving anything for this long. Nil, the default,
    # sends none.
    def keep_alive_timeout=(timeout : Time::Span?)
      raise ArgumentError.new("Keep-alive timeout must be positive") if timeout && !timeout.positive?
      LibNgtcp2.conn_set_keep_alive_timeout(conn, timeout ? Ngtcp2.nanoseconds(timeout) : UInt64::MAX)
      timeout
    end

    # How many bytes can be sent in one go without upsetting the network. When
    # they are sent, call `#update_packet_tx_time`, and wait for `#expiry`.
    def send_quantum : UInt64
      LibNgtcp2.conn_get_send_quantum(conn).to_u64
    end

    # Starts pacing: computes when the next burst of packets may be sent.
    def update_packet_tx_time(timestamp : UInt64 = Ngtcp2.timestamp) : Nil
      call { |conn| LibNgtcp2.conn_update_pkt_tx_time(conn, advance(timestamp)) }
    end
  end
end
