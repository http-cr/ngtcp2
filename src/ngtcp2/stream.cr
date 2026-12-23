require "log"

module Ngtcp2
  # Crystal wrapper for QUIC streams
  #
  # Streams in ngtcp2 are identified by an Int64 ID and don't have a dedicated
  # struct. This wrapper provides an ergonomic interface to stream operations
  # by holding both the stream ID and a reference to the parent connection.
  #
  # ## Usage
  #
  # ```
  # # Open a stream
  # stream = connection.open_bidi_stream
  #
  # # Write data
  # stream.write(path_storage, buffer, data, flags, timestamp)
  #
  # # Check flow control
  # available = stream.max_data_left
  #
  # # Shutdown when done
  # stream.shutdown
  # ```
  class Stream
    # Logger for `Ngtcp2::Stream` events.
    Log = ::Log.for(self)

    # Directionality of a QUIC stream when opening a new stream.
    #
    # ```
    # stream = Ngtcp2::Stream.new(connection, Ngtcp2::Stream::Direction::Bidi)
    # ```
    enum Direction
      # Bidirectional stream supporting both reading and writing.
      Bidi
      # Unidirectional stream supporting writing by the initiator and reading by the peer.
      Uni
    end

    @connection : Connection
    @stream_id : Int64

    # Create a Stream wrapper with an existing stream ID
    #
    # This constructor is useful for wrapping streams that were opened
    # elsewhere (e.g., by the peer).
    #
    # Optionally attach user_data to the stream for use in callbacks.
    #
    # ```
    # stream = Stream.new(connection, stream_id)
    # stream = Stream.new(connection, stream_id, user_data: Memory.box(my_context))
    # ```
    def initialize(@connection : Connection, @stream_id : Int64, user_data : Void* = Pointer(Void).null)
      self.user_data = user_data unless user_data.null?
      Log.debug { "Wrapped existing stream (id=#{@stream_id})" }
    end

    # Open a new stream
    #
    # Stream owns the storage location that the C library writes the stream ID into.
    #
    # Optionally attach user_data to the stream for use in callbacks.
    #
    # ```
    # stream = Stream.new(connection, Stream::Direction::Bidi)
    # stream = Stream.new(connection, Stream::Direction::Uni, user_data: Memory.box(my_context))
    # ```
    def initialize(@connection : Connection, direction : Direction, user_data : Void* = Pointer(Void).null)
      @stream_id = 0_i64

      result = case direction
               when Direction::Bidi
                 LibNgtcp2.ngtcp2_conn_open_bidi_stream(
                   @connection.to_unsafe,
                   pointerof(@stream_id),
                   user_data
                 )
               when Direction::Uni
                 LibNgtcp2.ngtcp2_conn_open_uni_stream(
                   @connection.to_unsafe,
                   pointerof(@stream_id),
                   user_data
                 )
               end

      Ngtcp2.check_error(result, "Failed to open #{direction.to_s.downcase}directional stream") if result && result != 0
      Log.info { "Opened #{direction.to_s.downcase}directional stream (id=#{@stream_id})" }
    end

    # Returns the 62-bit QUIC stream identifier.
    #
    # ```
    # stream = connection.open_bidi_stream
    # puts stream.stream_id
    # ```
    getter stream_id : Int64

    # Write stream data to a packet
    #
    # Returns a tuple of {bytes_written, data_written} where:
    # - bytes_written: Total packet size (or negative error code)
    # - data_written: Number of stream data bytes included in packet
    #
    # ```
    # written, data_written = stream.write(path, buffer, data, flags, timestamp)
    # ```
    def write(
      path : PathStorage,
      buffer : Bytes,
      data : Array(LibNgtcp2::Vec),
      flags : UInt32,
      timestamp : UInt64,
      pkt_info : PacketInfo? = nil,
    ) : {Int32, Int64}
      datalen = LibC::SSizeT.zero
      datav = data.empty? ? Pointer(LibNgtcp2::Vec).null : data.to_unsafe
      datavcnt = LibC::SizeT.new(data.size)

      written = LibNgtcp2.ngtcp2_conn_writev_stream_versioned(
        @connection.to_unsafe,
        path.path,
        LibNgtcp2::NGTCP2_PKT_INFO_VERSION,
        pkt_info ? pkt_info.to_unsafe : Pointer(LibNgtcp2::PktInfo).null,
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        pointerof(datalen),
        flags,
        @stream_id,
        datav,
        datavcnt,
        timestamp
      )

      {written.to_i32, datalen.to_i64}
    end

    # Extend the flow control window for this stream
    #
    # This tells the peer that more data can be sent on this stream.
    #
    # ```
    # stream.extend_max_offset(1024)
    # ```
    def extend_max_offset(datalen : UInt64)
      LibNgtcp2.ngtcp2_conn_extend_max_stream_offset(@connection.to_unsafe, @stream_id, datalen)
    end

    # Get remaining stream-level flow control window
    #
    # ```
    # available = stream.max_data_left
    # ```
    def max_data_left : UInt64
      LibNgtcp2.ngtcp2_conn_get_max_stream_data_left(@connection.to_unsafe, @stream_id)
    end

    # Get stream packet loss count
    #
    # Returns the number of packets lost for this stream.
    #
    # ```
    # losses = stream.loss_count
    # ```
    def loss_count : Int32
      LibNgtcp2.ngtcp2_conn_get_stream_loss_count(@connection.to_unsafe, @stream_id).to_i32
    end

    # Check if this stream belongs to the local endpoint
    #
    # ```
    # stream.local? # => true or false
    # ```
    def local? : Bool
      LibNgtcp2.ngtcp2_conn_is_local_stream(@connection.to_unsafe, @stream_id) != 0
    end

    # Shutdown the stream in both directions
    #
    # ```
    # stream.shutdown
    # stream.shutdown(app_error_code: 0x123)
    # ```
    def shutdown(app_error_code : UInt64 = 0, flags : UInt32 = 0)
      Log.debug { "Shutting down stream #{@stream_id} (app_error_code=#{app_error_code})" }
      result = LibNgtcp2.ngtcp2_conn_shutdown_stream(@connection.to_unsafe, flags, @stream_id, app_error_code)
      Ngtcp2.check_error(result) if result < 0
    end

    # Shutdown stream write direction
    #
    # ```
    # stream.shutdown_write
    # ```
    def shutdown_write(app_error_code : UInt64 = 0, flags : UInt32 = 0)
      Log.debug { "Shutting down stream #{@stream_id} write (app_error_code=#{app_error_code})" }
      result = LibNgtcp2.ngtcp2_conn_shutdown_stream_write(@connection.to_unsafe, flags, @stream_id, app_error_code)
      Ngtcp2.check_error(result) if result < 0
    end

    # Shutdown stream read direction
    #
    # ```
    # stream.shutdown_read
    # ```
    def shutdown_read(app_error_code : UInt64 = 0, flags : UInt32 = 0)
      Log.debug { "Shutting down stream #{@stream_id} read (app_error_code=#{app_error_code})" }
      result = LibNgtcp2.ngtcp2_conn_shutdown_stream_read(@connection.to_unsafe, flags, @stream_id, app_error_code)
      Ngtcp2.check_error(result) if result < 0
    end

    # Set user data associated with this stream
    #
    # This allows attaching custom data to a stream for use in callbacks.
    # The data must be boxed using Memory.box.
    #
    # ```
    # user_data = Memory.box(my_stream_context)
    # stream.user_data = user_data
    # ```
    def user_data=(data : Void*)
      result = LibNgtcp2.ngtcp2_conn_set_stream_user_data(@connection.to_unsafe, @stream_id, data)
      Ngtcp2.check_error(result, "Failed to set stream user data") if result != 0
    end

    # Get user data associated with this stream
    #
    # Returns the user data pointer previously set with user_data=.
    # Use Memory.unbox to retrieve the original Crystal object.
    #
    # ```
    # user_data = stream.user_data
    # context = Memory.unbox(MyContext, user_data) if user_data
    # ```
    def user_data : Void*
      LibNgtcp2.ngtcp2_conn_get_stream_user_data(@connection.to_unsafe, @stream_id)
    end

    # Returns the stream ID as an `Int64` for FFI integration.
    #
    # This allows `Stream` to be converted to `Int64` for use with lower-level APIs.
    #
    # ```
    # raw_id = stream.to_unsafe
    # ```
    def to_unsafe : Int64
      @stream_id
    end

    # Writes a debug representation including stream ID and locality to *io*.
    #
    # ```
    # puts stream.inspect
    # ```
    def inspect(io : IO) : Nil
      io << "Stream(id=" << @stream_id << ", local=" << local? << ")"
    end

    # Writes a concise string representation of the stream to *io*.
    #
    # ```
    # puts stream.to_s
    # ```
    def to_s(io : IO) : Nil
      io << "Stream(" << @stream_id << ")"
    end
  end
end
