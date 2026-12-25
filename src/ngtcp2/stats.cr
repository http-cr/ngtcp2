module Ngtcp2
  # A snapshot of the state of a connection. See `Connection#stats`.
  struct Stats
    @native : LibNgtcp2::ConnInfo

    # :nodoc:
    def initialize(@native : LibNgtcp2::ConnInfo)
    end

    # The most recent round-trip time sample. Nil until there is one.
    def latest_rtt : Time::Span?
      Ngtcp2.span(@native.latest_rtt) if rtt_sampled?
    end

    # The smallest round-trip time seen. Nil until there is one.
    def min_rtt : Time::Span?
      Ngtcp2.span(@native.min_rtt) if rtt_sampled?
    end

    # The smoothed round-trip time. Starts at `Settings#initial_rtt`.
    def smoothed_rtt : Time::Span
      Ngtcp2.span(@native.smoothed_rtt)
    end

    # The variation of the round-trip time.
    def rtt_variation : Time::Span
      Ngtcp2.span(@native.rttvar)
    end

    # The slow start threshold. Nil until congestion was encountered.
    def slow_start_threshold : UInt64?
      @native.ssthresh unless @native.ssthresh == UInt64::MAX
    end

    {% for name, field in {
                            congestion_window: "cwnd",
                            bytes_in_flight:   "bytes_in_flight",
                            packets_sent:      "pkt_sent",
                            bytes_sent:        "bytes_sent",
                            packets_received:  "pkt_recv",
                            bytes_received:    "bytes_recv",
                            packets_lost:      "pkt_lost",
                            bytes_lost:        "bytes_lost",
                            pings_received:    "ping_recv",
                            packets_discarded: "pkt_discarded",
                          } %}
      def {{ name }} : UInt64
        @native.{{ field.id }}
      end
    {% end %}

    private def rtt_sampled? : Bool
      @native.min_rtt != UInt64::MAX
    end
  end
end
