module Ngtcp2
  class Connection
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
  end
end
