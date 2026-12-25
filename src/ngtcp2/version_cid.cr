module Ngtcp2
  # The version independent fields of a QUIC packet (RFC 8999): all that is
  # needed to route it. See `Packet.decode_version_cid`.
  #
  # `#dcid` and `#scid` are views of the packet, so they are valid only as long
  # as its buffer is. They can be up to 255 bytes long if the version is not
  # supported, which `ConnectionID` cannot hold.
  struct VersionCID
    # Zero for short header packets and for Version Negotiation packets.
    getter version : UInt32
    # Whether the packet has a long header.
    getter? long_header : Bool
    getter dcid : Bytes
    # Empty for short header packets.
    getter scid : Bytes

    # :nodoc:
    def initialize(@version, @long_header, @dcid, @scid)
    end

    # Whether the version is unknown to ngtcp2, so that a server should answer
    # with `Packet.write_version_negotiation`.
    def negotiation_required? : Bool
      @version != 0 && !Ngtcp2.supported_version?(@version)
    end
  end
end
