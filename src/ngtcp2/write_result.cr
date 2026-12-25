module Ngtcp2
  # The outcome of `Connection#write_packet`, `Connection#write_stream` and
  # `Connection#write_datagram`.
  struct WriteResult
    getter status : WriteStatus
    # The size of the packet at the start of the buffer. Zero unless `#status`
    # is `WriteStatus::Packet`.
    getter size : Int32
    # How many bytes of the given stream data were put into the packet. Nil if
    # none were and, in case of empty data, no STREAM frame was written either.
    getter stream_bytes : Int32?
    # Whether the end of the stream was put into the packet.
    getter? fin : Bool
    # Whether the datagram was put into the packet.
    getter? datagram_accepted : Bool
    # The ECN codepoint the packet has to be sent with.
    getter ecn : ECN

    # :nodoc:
    def initialize(@status, @size = 0, @stream_bytes = nil, @fin = false, @datagram_accepted = false, @ecn = ECN::NotECT)
    end

    # Whether a packet is ready to be sent.
    def packet? : Bool
      @status.packet?
    end
  end
end
