module Ngtcp2
  # Reads and writes the packets that are handled outside of a `Connection`.
  #
  # A server looks at every datagram with `decode_version_cid`, passes it to the
  # connection that owns the destination connection ID if there is one, and
  # otherwise goes on with `accept`:
  #
  # ```
  # connections = {} of Ngtcp2::ConnectionID => Ngtcp2::Connection
  # datagram = Bytes.new(1200)
  # reply = Bytes.new(1200)
  #
  # if ids = Ngtcp2::Packet.decode_version_cid(datagram, 16)
  #   if ids.negotiation_required?
  #     Ngtcp2::Packet.write_version_negotiation(reply, ids)
  #   elsif connection = connections[Ngtcp2::ConnectionID.new(ids.dcid)]?
  #     # connection.read_packet(...)
  #   elsif header = Ngtcp2::Packet.accept(datagram)
  #     # Ngtcp2::Connection.server(header: header, ...)
  #   end
  # end
  # ```
  #
  # The writing methods return the size of the packet written to the start of
  # *dest*, and raise `LibraryError` with `ErrorCode::NoBuffer` if it does not
  # fit.
  module Packet
    # A reserved version (RFC 9000 section 15), sent along by default in Version
    # Negotiation packets so that clients keep ignoring unknown versions.
    GREASE_VERSION = 0x1a2a3a4a_u32

    # The size of the stateless resets written if the trigger is large enough:
    # that of a small packet with a 20 byte connection ID.
    STATELESS_RESET_SIZE = 42

    # Decodes the fields needed to route a packet. Short header packets do not
    # say how long their connection ID is, so *short_dcid_size* has to be the
    # size of the connection IDs issued.
    #
    # Returns nil if the packet should be dropped: it is malformed, or has an
    # unsupported version but is shorter than 1200 bytes. The connection IDs
    # can refer to any connection, so look them up even if
    # `VersionCID#negotiation_required?`.
    def self.decode_version_cid(packet : Bytes, short_dcid_size : Int) : VersionCID?
      check_cid_size(short_dcid_size)
      status = LibNgtcp2.pkt_decode_version_cid(out native, packet, packet.size, short_dcid_size)
      return unless status == 0 || status == ErrorCode::VersionNegotiation.value
      scid = native.scidlen == 0 ? Bytes.empty : Bytes.new(native.scid, native.scidlen)
      VersionCID.new(native.version, packet[0].bit(7) == 1, Bytes.new(native.dcid, native.dcidlen), scid)
    end

    # Returns the header if a server may create a connection for *packet*: it is
    # an Initial packet of a supported version in a datagram of at least 1200
    # bytes, or a 0-RTT packet that arrived early. Returns nil otherwise.
    #
    # Only Initial packets can start a connection, so a 0-RTT packet should be
    # dropped, or kept until the Initial packet arrives.
    def self.accept(packet : Bytes) : PacketHeader?
      native = LibNgtcp2::PktHd.new
      return unless LibNgtcp2.accept(pointerof(native), packet, packet.size) == 0
      PacketHeader.new(native)
    end

    # Decodes a long header. Returns nil if it is malformed.
    def self.decode_long(packet : Bytes) : PacketHeader?
      native = LibNgtcp2::PktHd.new
      return if LibNgtcp2.pkt_decode_hd_long(pointerof(native), packet, packet.size) < 0
      PacketHeader.new(native)
    end

    # Decodes a short header whose connection ID has *dcid_size* bytes. Returns
    # nil if it is malformed.
    def self.decode_short(packet : Bytes, dcid_size : Int) : PacketHeader?
      check_cid_size(dcid_size)
      native = LibNgtcp2::PktHd.new
      return if LibNgtcp2.pkt_decode_hd_short(pointerof(native), packet, packet.size, dcid_size) < 0
      PacketHeader.new(native)
    end

    # Writes a Version Negotiation packet in response to *request*, which offers
    # *versions* and a reserved one that clients have to ignore. The client's own
    # version cannot be offered: it would ignore the packet.
    def self.write_version_negotiation(dest : Bytes, request : VersionCID,
                                       versions : Indexable(UInt32) = {QUIC_V1, QUIC_V2}) : Int32
      raise ArgumentError.new("No versions to offer") if versions.empty?
      raise ArgumentError.new("The client's version is among those offered") if request.version.in?(versions)
      raise ArgumentError.new("Only long header packets can be answered") unless request.long_header?
      list = versions.to_a
      # Clients may have chosen a reserved version themselves.
      list << (request.version == GREASE_VERSION ? GREASE_VERSION.rotate_left(8) : GREASE_VERSION)
      # The names are those of the packet written, so they are swapped.
      check LibNgtcp2.pkt_write_version_negotiation(dest, dest.size, Random::Secure.rand(UInt8),
        request.scid, request.scid.size, request.dcid, request.dcid.size, list, list.size)
    end

    # Writes a stateless reset (RFC 9000 section 10.3) in response to a packet
    # of *trigger_size* bytes that belongs to no connection.
    #
    # The reset is always smaller than the trigger, so that two endpoints cannot
    # keep resetting each other. Returns 0 and writes nothing if the trigger is
    # too small to be answered. Limit the rate at which resets are sent.
    def self.write_stateless_reset(dest : Bytes, token : StatelessResetToken, trigger_size : Int) : Int32
      size = Math.min(trigger_size - 1, STATELESS_RESET_SIZE)
      random_size = size - StatelessResetToken::SIZE
      return 0 if random_size < LibNgtcp2::MIN_STATELESS_RESET_RANDLEN
      random = uninitialized UInt8[STATELESS_RESET_SIZE]
      Random::Secure.random_bytes(random.to_slice)
      native = token.to_native
      check LibNgtcp2.pkt_write_stateless_reset2(dest, dest.size, pointerof(native), random, random_size)
    end

    # Writes a Retry packet in response to the Initial packet with *header*.
    # *scid* is a new connection ID that the client will send its next Initial
    # packet to, and *token* comes from `TokenSecret#retry_token`.
    def self.write_retry(dest : Bytes, header : PacketHeader, scid : ConnectionID, token : Bytes) : Int32
      raise ArgumentError.new("A Retry packet needs a new connection ID") if scid == header.dcid
      raise ArgumentError.new("A Retry packet needs a token") if token.empty?
      client, retry, original = header.scid.to_native, scid.to_native, header.dcid.to_native
      check LibNgtcp2Crypto.write_retry(dest, dest.size, header.version,
        pointerof(client), pointerof(retry), pointerof(original), token, token.size)
    end

    # Writes an Initial packet with a CONNECTION_CLOSE frame, which refuses the
    # connection asked for by the Initial packet with *header*.
    def self.write_connection_close(dest : Bytes, header : PacketHeader, error_code : TransportErrorCode,
                                    reason : String = "") : Int32
      client, server = header.scid.to_native, header.dcid.to_native
      check LibNgtcp2Crypto.write_connection_close(dest, dest.size, header.version,
        pointerof(client), pointerof(server), error_code.value, reason, reason.bytesize)
    end

    private def self.check(result : LibC::SSizeT) : Int32
      raise LibraryError.for(result) if result < 0
      result.to_i32
    end

    private def self.check_cid_size(size : Int) : Nil
      raise ArgumentError.new("Invalid connection ID size: #{size}") unless 0 <= size <= ConnectionID::MAX_SIZE
    end
  end
end
