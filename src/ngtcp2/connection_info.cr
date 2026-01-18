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

    # Creates a new ConnectionInfo structure initialized with zeros.
    #
    # This is typically populated by calling `Connection#get_conn_info`.
    def initialize
      @conn_info = LibNgtcp2::ConnInfo.new(
        latest_rtt: 0_u64,
        min_rtt: 0_u64,
        smoothed_rtt: 0_u64,
        rttvar: 0_u64,
        cwnd: 0_u64,
        ssthresh: 0_u64,
        bytes_in_flight: 0_u64,
        max_tx_udp_payload_size: 0_u64,
        bytes_lost: 0_u64
      )
    end

    # Returns the most recent RTT (Round-Trip Time) measurement.
    #
    # This is the time between sending a packet and receiving its acknowledgment.
    # The latest RTT can be volatile and is used to compute the smoothed RTT.
    def latest_rtt : Time::Span
      Time::Span.new(nanoseconds: @conn_info.latest_rtt.to_i64)
    end

    # Returns the minimum RTT observed during the connection.
    #
    # This represents the best-case network latency without congestion or
    # queueing delays. It's useful as a baseline for detecting increased latency.
    def min_rtt : Time::Span
      Time::Span.new(nanoseconds: @conn_info.min_rtt.to_i64)
    end

    # Returns the smoothed RTT using an exponential moving average.
    #
    # This is the primary RTT estimate used for timeout calculations and
    # congestion control decisions. It filters out short-term fluctuations
    # to provide a stable estimate of network latency.
    def smoothed_rtt : Time::Span
      Time::Span.new(nanoseconds: @conn_info.smoothed_rtt.to_i64)
    end

    # Returns the RTT variance (variation from smoothed RTT).
    #
    # High variance indicates unstable network conditions with fluctuating
    # latency. This is used to compute retransmission timeouts with appropriate
    # safety margins.
    def rttvar : Time::Span
      Time::Span.new(nanoseconds: @conn_info.rttvar.to_i64)
    end

    # Returns the congestion window size in bytes.
    #
    # The congestion window limits how much data can be in flight (sent but
    # unacknowledged) at any time. It grows during slow start and congestion
    # avoidance, and shrinks when packet loss is detected. This is the primary
    # mechanism for congestion control.
    def cwnd : UInt64
      @conn_info.cwnd
    end

    # Returns the slow start threshold in bytes.
    #
    # When cwnd exceeds ssthresh, the connection transitions from slow start
    # (exponential growth) to congestion avoidance (linear growth). This value
    # is reduced when congestion is detected.
    def ssthresh : UInt64
      @conn_info.ssthresh
    end

    # Returns the number of bytes currently in flight.
    #
    # This is the amount of data that has been sent but not yet acknowledged.
    # When bytes_in_flight approaches cwnd, the sender must wait for ACKs
    # before sending more data.
    def bytes_in_flight : UInt64
      @conn_info.bytes_in_flight
    end

    # Returns the maximum UDP payload size for transmission in bytes.
    #
    # This is determined by PMTU (Path MTU) discovery and represents the
    # largest packet that can be sent without fragmentation. Typical values
    # are 1200-1500 bytes depending on network path.
    def max_tx_udp_payload_size : UInt64
      @conn_info.max_tx_udp_payload_size
    end

    # Returns the total number of bytes lost during the connection.
    #
    # This includes all data that was sent but deemed lost due to timeout
    # or explicit congestion signals. High values indicate poor network
    # conditions or congestion.
    def bytes_lost : UInt64
      @conn_info.bytes_lost
    end

    # Returns the raw conn info pointer for FFI integration.
    #
    # This is used internally to pass connection info to ngtcp2 C functions.
    def to_unsafe : Pointer(LibNgtcp2::ConnInfo)
      pointerof(@conn_info)
    end

    # Returns a string representation of the connection statistics.
    #
    # Includes key metrics: RTT measurements, congestion window, bytes in
    # flight, and bytes lost.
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
