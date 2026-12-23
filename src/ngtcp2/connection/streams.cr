module Ngtcp2
  class Connection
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

    # Flow Control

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
  end
end
