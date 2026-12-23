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

    # Generates an outgoing QUIC packet (handshake, ACK, control frames, etc.) into *buffer*.
    #
    # Returns the number of bytes written (`0` if nothing to send), or a negative error code.
    #
    # ```
    # buf = Bytes.new(1452)
    # written = connection.write_packet(path, buf, timestamp)
    # socket.send(buf[0, written]) if written > 0
    # ```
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

    # Returns the absolute timestamp (in nanoseconds) when the connection's next timer expires.
    #
    # ```
    # deadline = connection.expiry
    # ```
    def expiry : UInt64
      LibNgtcp2.ngtcp2_conn_get_expiry(@handle)
    end

    # Processes timer expiration at *timestamp* (retransmissions, idle timeout, handshake timeout).
    #
    # Raises `Ngtcp2::Error` if the connection has timed out or encountered a fatal error.
    #
    # ```
    # if now >= connection.expiry
    #   connection.handle_expiry(now)
    # end
    # ```
    def handle_expiry(timestamp : UInt64)
      Log.trace { "Handling connection expiry at timestamp #{timestamp}" }
      result = LibNgtcp2.ngtcp2_conn_handle_expiry(@handle, timestamp)
      Ngtcp2.check_error(result) if result < 0
    end

    # Returns the current Probe Timeout (PTO) duration in nanoseconds.
    #
    # ```
    # pto_ns = connection.pto
    # ```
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

    # Writes a `CONNECTION_CLOSE` packet into *buffer* using *ccerr* and returns the bytes written.
    #
    # Raises `Ngtcp2::Error` on failure.
    #
    # ```
    # ccerr = Ngtcp2::ConnectionCloseError.new.set_application_error(0_u64, "Closing")
    # buf = Bytes.new(1452)
    # written = connection.write_connection_close(path, buf, ccerr, timestamp)
    # socket.send(buf[0, written]) if written > 0
    # ```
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

    # Writes multiple coalesced QUIC packets for UDP GSO (Generic Segmentation Offload).
    #
    # Invokes *write_pkt* to fill individual packets into *buffer* and returns
    # `{total_bytes_written, gso_segment_size}`. Raises `Ngtcp2::Error` on failure.
    #
    # ```
    # written, gsolen = connection.write_aggregate_pkt(path, buffer, write_cb, timestamp)
    # ```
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

    # Writes up to *num_pkts* coalesced QUIC packets for UDP GSO.
    #
    # If *num_pkts* is `0`, writes as many packets as fit in *buffer*. Returns
    # `{total_bytes_written, gso_segment_size}` and raises `Ngtcp2::Error` on failure.
    #
    # ```
    # written, gsolen = connection.write_aggregate_pkt2(path, buffer, write_cb, 16, timestamp)
    # ```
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
