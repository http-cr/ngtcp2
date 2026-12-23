module Ngtcp2
  # Wrapper for ngtcp2_conn_info
  #
  # Provides comprehensive connection statistics including RTT measurements,
  # congestion control state, and transmission metrics. This information is
  # useful for monitoring connection health, debugging performance issues,
  # and implementing adaptive behavior.
  #
  # ## Usage Example
  #
  # ```
  # # Get connection statistics
  # conn_info = ConnectionInfo.new
  # connection.get_conn_info(conn_info)
  #
  # # Monitor RTT for latency-sensitive applications
  # if conn_info.smoothed_rtt > 100.milliseconds
  #   puts "High latency detected: #{conn_info.smoothed_rtt}"
  # end
  #
  # # Check congestion control state
  # utilization = conn_info.bytes_in_flight.to_f / conn_info.cwnd.to_f
  # if utilization > 0.9
  #   puts "Approaching congestion window limit"
  # end
  #
  # # Monitor packet loss
  # if conn_info.bytes_lost > 0
  #   loss_rate = conn_info.bytes_lost.to_f / (conn_info.bytes_in_flight + conn_info.bytes_lost)
  #   puts "Packet loss rate: #{(loss_rate * 100).round(2)}%"
  # end
  #
  # # Display full statistics
  # puts conn_info
  # ```
  class ConnectionInfo
    @conn_info : LibNgtcp2::ConnInfo

    # Creates a new `ConnectionInfo` structure initialized with zeros.
    #
    # This is typically populated by calling `Connection#get_conn_info`.
    #
    # ```
    # info = Ngtcp2::ConnectionInfo.new
    # connection.get_conn_info(info)
    # ```
    def initialize
      @conn_info = LibNgtcp2::ConnInfo.new
    end

    # Returns the most recent RTT (Round-Trip Time) measurement.
    #
    # This is the time between sending a packet and receiving its acknowledgment.
    # The latest RTT can be volatile and is used to compute the smoothed RTT.
    #
    # ```
    # puts "Latest RTT: #{info.latest_rtt}"
    # ```
    def latest_rtt : Time::Span
      Time::Span.new(nanoseconds: @conn_info.latest_rtt.to_i64)
    end

    # Returns the minimum RTT observed during the connection.
    #
    # This represents the best-case network latency without congestion or
    # queueing delays. It is useful as a baseline for detecting increased latency.
    #
    # ```
    # puts "Min RTT: #{info.min_rtt}"
    # ```
    def min_rtt : Time::Span
      Time::Span.new(nanoseconds: @conn_info.min_rtt.to_i64)
    end

    # Returns the smoothed RTT using an exponential moving average.
    #
    # This is the primary RTT estimate used for timeout calculations and
    # congestion control decisions. It filters out short-term fluctuations
    # to provide a stable estimate of network latency.
    #
    # ```
    # puts "Smoothed RTT: #{info.smoothed_rtt}"
    # ```
    def smoothed_rtt : Time::Span
      Time::Span.new(nanoseconds: @conn_info.smoothed_rtt.to_i64)
    end

    # Returns the RTT variance (variation from smoothed RTT).
    #
    # High variance indicates unstable network conditions with fluctuating
    # latency. This is used to compute retransmission timeouts with appropriate
    # safety margins.
    #
    # ```
    # puts "RTT variance: #{info.rttvar}"
    # ```
    def rttvar : Time::Span
      Time::Span.new(nanoseconds: @conn_info.rttvar.to_i64)
    end

    # Returns the congestion window size in bytes.
    #
    # The congestion window limits how much data can be in flight (sent but
    # unacknowledged) at any time. It grows during slow start and congestion
    # avoidance, and shrinks when packet loss is detected.
    #
    # ```
    # puts "Congestion window: #{info.cwnd} bytes"
    # ```
    def cwnd : UInt64
      @conn_info.cwnd
    end

    # Returns the slow start threshold in bytes.
    #
    # When `cwnd` exceeds `ssthresh`, the connection transitions from slow start
    # (exponential growth) to congestion avoidance (linear growth). This value
    # is reduced when congestion is detected.
    #
    # ```
    # puts "Slow start threshold: #{info.ssthresh} bytes"
    # ```
    def ssthresh : UInt64
      @conn_info.ssthresh
    end

    # Returns the number of bytes currently in flight.
    #
    # This is the amount of data that has been sent but not yet acknowledged.
    # When `bytes_in_flight` approaches `cwnd`, the sender must wait for ACKs
    # before sending more data.
    #
    # ```
    # puts "In flight: #{info.bytes_in_flight} bytes"
    # ```
    def bytes_in_flight : UInt64
      @conn_info.bytes_in_flight
    end

    # Returns the total number of QUIC packets sent on this connection.
    #
    # ```
    # puts "Packets sent: #{info.pkt_sent}"
    # ```
    def pkt_sent : UInt64
      @conn_info.pkt_sent
    end

    # Returns the total number of bytes sent on this connection.
    #
    # ```
    # puts "Bytes sent: #{info.bytes_sent}"
    # ```
    def bytes_sent : UInt64
      @conn_info.bytes_sent
    end

    # Returns the total number of QUIC packets received on this connection.
    #
    # ```
    # puts "Packets received: #{info.pkt_recv}"
    # ```
    def pkt_recv : UInt64
      @conn_info.pkt_recv
    end

    # Returns the total number of bytes received on this connection.
    #
    # ```
    # puts "Bytes received: #{info.bytes_recv}"
    # ```
    def bytes_recv : UInt64
      @conn_info.bytes_recv
    end

    # Returns the total number of packets declared lost on this connection.
    #
    # ```
    # puts "Packets lost: #{info.pkt_lost}"
    # ```
    def pkt_lost : UInt64
      @conn_info.pkt_lost
    end

    # Returns the total number of bytes declared lost on this connection.
    #
    # ```
    # puts "Bytes lost: #{info.bytes_lost}"
    # ```
    def bytes_lost : UInt64
      @conn_info.bytes_lost
    end

    # Returns the number of `PING` frames received on this connection.
    #
    # ```
    # puts "PING frames received: #{info.ping_recv}"
    # ```
    def ping_recv : UInt64
      @conn_info.ping_recv
    end

    # Returns the number of received packets discarded before processing.
    #
    # ```
    # puts "Packets discarded: #{info.pkt_discarded}"
    # ```
    def pkt_discarded : UInt64
      @conn_info.pkt_discarded
    end

    # :nodoc:
    # Returns the raw `LibNgtcp2::ConnInfo*` pointer for FFI integration.
    #
    # This is used internally to pass connection info to ngtcp2 C functions.
    #
    # ```
    # raw_ptr = info.to_unsafe
    # ```
    def to_unsafe : Pointer(LibNgtcp2::ConnInfo)
      pointerof(@conn_info)
    end

    # Writes a summary of the connection statistics to *io*.
    #
    # Includes key metrics: RTT measurements, congestion window, bytes in
    # flight, and bytes lost.
    #
    # ```
    # puts info.to_s
    # ```
    def to_s(io : IO)
      io << "ConnectionInfo("
      io << "latest_rtt=" << latest_rtt
      io << ", min_rtt=" << min_rtt
      io << ", smoothed_rtt=" << smoothed_rtt
      io << ", cwnd=" << cwnd
      io << ", bytes_in_flight=" << bytes_in_flight
      io << ", bytes_lost=" << bytes_lost
      io << ")"
    end
  end
end
