module Ngtcp2
  # Packet utilities for encoding and decoding QUIC packets
  #
  # This module provides methods for generating special QUIC packets
  # used for server-side connection management without maintaining state,
  # as well as methods for decoding packet headers.
  module Packet
    # Decoded version and connection ID information from a packet
    #
    # This is returned by `decode_version_cid` and contains the
    # QUIC version and connection IDs extracted from a packet.
    class VersionCID
      getter version : UInt32
      getter dcid : Bytes
      getter scid : Bytes

      def initialize(@version : UInt32, @dcid : Bytes, @scid : Bytes)
      end
    end

    # Decoded packet header information
    #
    # This is returned by `decode_header_long` and `decode_header_short`
    # and contains the full packet header information.
    class Header
      getter dcid : ConnectionID
      getter scid : ConnectionID?
      getter packet_number : Int64
      getter token : Bytes?
      getter version : UInt32
      getter type : UInt8
      getter flags : UInt8

      def initialize(
        @dcid : ConnectionID,
        @scid : ConnectionID?,
        @packet_number : Int64,
        @token : Bytes?,
        @version : UInt32,
        @type : UInt8,
        @flags : UInt8,
      )
      end
    end

    # Write a Retry packet
    #
    # Retry packets are sent by servers to validate the client's address
    # before allocating connection state (DoS protection).
    #
    # **Note**: This uses the crypto library's retry packet generation
    # which handles encryption automatically. For low-level control,
    # use `ngtcp2_pkt_write_retry` directly via `LibNgtcp2`.
    #
    # Returns the number of bytes written to the buffer, or nil on error.
    #
    # ```
    # token = Ngtcp2::CryptoToken.generate_retry_token2(...)
    # buffer = Bytes.new(1500)
    # if written = Ngtcp2::Packet.write_retry(
    #      buffer,
    #      version: LibNgtcp2::NGTCP2_PROTO_VER_V1,
    #      dcid: client_dcid,
    #      scid: server_scid,
    #      odcid: original_dcid,
    #      token: token
    #    )
    #   send_udp_packet(buffer[0, written])
    # end
    # ```
    def self.write_retry(
      buffer : Bytes,
      version : UInt32,
      dcid : ConnectionID,
      scid : ConnectionID,
      odcid : ConnectionID,
      token : Bytes,
    ) : Int32?
      # Use the crypto library's version which handles encryption
      CryptoUtils.write_retry(buffer, version, dcid, scid, odcid, token)
    end

    # Write a Stateless Reset packet
    #
    # Stateless reset packets allow a server to close a connection without
    # maintaining state, using only a pre-shared token.
    #
    # Returns the number of bytes written to the buffer, or nil on error.
    #
    # ```
    # buffer = Bytes.new(1500)
    # random_data = Random::Secure.random_bytes(16)
    # if written = Ngtcp2::Packet.write_stateless_reset(
    #      buffer,
    #      stateless_reset_token: saved_token,
    #      rand: random_data
    #    )
    #   send_udp_packet(buffer[0, written])
    # end
    # ```
    def self.write_stateless_reset(
      buffer : Bytes,
      stateless_reset_token : Bytes,
      rand : Bytes,
    ) : Int32?
      raise ArgumentError.new("Token must be 16 bytes") unless stateless_reset_token.size == 16

      written = LibNgtcp2.ngtcp2_pkt_write_stateless_reset(
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        stateless_reset_token.to_unsafe,
        rand.to_unsafe,
        LibC::SizeT.new(rand.size)
      )

      return nil if written < 0
      written.to_i32
    end

    # Write a Version Negotiation packet
    #
    # Version negotiation packets inform the client which QUIC versions
    # the server supports when the client uses an unsupported version.
    #
    # Returns the number of bytes written to the buffer, or nil on error.
    #
    # ```
    # buffer = Bytes.new(1500)
    # supported_versions = [LibNgtcp2::NGTCP2_PROTO_VER_V1]
    # if written = Ngtcp2::Packet.write_version_negotiation(
    #      buffer,
    #      dcid: client_dcid.to_bytes,
    #      scid: server_scid.to_bytes,
    #      supported_versions: supported_versions
    #    )
    #   send_udp_packet(buffer[0, written])
    # end
    # ```
    def self.write_version_negotiation(
      buffer : Bytes,
      dcid : Bytes,
      scid : Bytes,
      supported_versions : Array(UInt32),
    ) : Int32?
      # Generate random byte for unused field
      unused_random = Random::Secure.rand(256).to_u8

      written = LibNgtcp2.ngtcp2_pkt_write_version_negotiation(
        buffer.to_unsafe,
        LibC::SizeT.new(buffer.size),
        unused_random,
        dcid.to_unsafe,
        LibC::SizeT.new(dcid.size),
        scid.to_unsafe,
        LibC::SizeT.new(scid.size),
        supported_versions.to_unsafe,
        LibC::SizeT.new(supported_versions.size)
      )

      return nil if written < 0
      written.to_i32
    end

    # Decode version and connection IDs from a packet
    #
    # This is useful for servers to validate incoming packets before
    # creating a connection. It extracts the QUIC version, destination
    # connection ID (DCID), and source connection ID (SCID).
    #
    # Parameters:
    # - packet: The raw packet data
    # - short_dcid_len: Expected DCID length for short header packets (usually 8)
    #
    # Returns a `VersionCID` object or nil on error.
    #
    # ```
    # if vcid = Ngtcp2::Packet.decode_version_cid(packet_data, 8)
    #   puts "Version: #{vcid.version.to_s(16)}"
    #   puts "DCID: #{vcid.dcid.hexstring}"
    #   puts "SCID: #{vcid.scid.hexstring}"
    # end
    # ```
    def self.decode_version_cid(packet : Bytes, short_dcid_len : Int32 = 8) : VersionCID?
      vcid = LibNgtcp2::VersionCID.new
      result = LibNgtcp2.ngtcp2_pkt_decode_version_cid(
        pointerof(vcid),
        packet.to_unsafe,
        LibC::SizeT.new(packet.size),
        LibC::SizeT.new(short_dcid_len)
      )

      return nil if result != 0

      # Copy the CID data to Crystal Bytes objects
      dcid = Bytes.new(vcid.dcidlen.to_i32)
      dcid.copy_from(vcid.dcid, vcid.dcidlen.to_i32) if vcid.dcidlen > 0

      scid = Bytes.new(vcid.scidlen.to_i32)
      scid.copy_from(vcid.scid, vcid.scidlen.to_i32) if vcid.scidlen > 0

      VersionCID.new(vcid.version, dcid, scid)
    end

    # Decode a long header packet
    #
    # Long header packets are used during the handshake phase (Initial,
    # 0-RTT, Handshake, Retry). This decodes the full packet header.
    #
    # Returns a `Header` object and the number of bytes consumed,
    # or nil on error.
    #
    # ```
    # if result = Ngtcp2::Packet.decode_header_long(packet_data)
    #   header, consumed = result
    #   puts "Packet type: #{header.type}"
    #   puts "Version: #{header.version.to_s(16)}"
    #   puts "Consumed #{consumed} bytes"
    # end
    # ```
    def self.decode_header_long(packet : Bytes) : {Header, Int32}?
      hd = LibNgtcp2::PktHd.new
      consumed = LibNgtcp2.ngtcp2_pkt_decode_hd_long(
        pointerof(hd),
        packet.to_unsafe,
        LibC::SizeT.new(packet.size)
      )

      return nil if consumed < 0

      # Extract token if present
      token = if hd.tokenlen > 0 && !hd.token.null?
                token_bytes = Bytes.new(hd.tokenlen.to_i32)
                token_bytes.copy_from(hd.token, hd.tokenlen.to_i32)
                token_bytes
              else
                nil
              end

      # Extract CID bytes from the struct
      dcid_bytes = Bytes.new(hd.dcid.datalen.to_i) { |i| hd.dcid.data[i] }

      # SCID is present in long headers
      scid = if hd.scid.datalen > 0
               scid_bytes = Bytes.new(hd.scid.datalen.to_i) { |i| hd.scid.data[i] }
               ConnectionID.new(scid_bytes)
             else
               nil
             end

      header = Header.new(
        dcid: ConnectionID.new(dcid_bytes),
        scid: scid,
        packet_number: hd.pkt_num,
        token: token,
        version: hd.version,
        type: hd.type,
        flags: hd.flags
      )

      {header, consumed.to_i32}
    end

    # Decode a short header packet
    #
    # Short header packets are used during the 1-RTT phase (after handshake).
    # They have a minimal header for efficiency.
    #
    # Parameters:
    # - packet: The raw packet data
    # - dcid_len: Length of the destination connection ID
    #
    # Returns a `Header` object and the number of bytes consumed,
    # or nil on error.
    #
    # ```
    # if result = Ngtcp2::Packet.decode_header_short(packet_data, 8)
    #   header, consumed = result
    #   puts "Packet number: #{header.packet_number}"
    #   puts "Consumed #{consumed} bytes"
    # end
    # ```
    def self.decode_header_short(packet : Bytes, dcid_len : Int32) : {Header, Int32}?
      hd = LibNgtcp2::PktHd.new
      consumed = LibNgtcp2.ngtcp2_pkt_decode_hd_short(
        pointerof(hd),
        packet.to_unsafe,
        LibC::SizeT.new(packet.size),
        LibC::SizeT.new(dcid_len)
      )

      return nil if consumed < 0

      # Extract CID bytes from the struct
      dcid_bytes = Bytes.new(hd.dcid.datalen.to_i) { |i| hd.dcid.data[i] }

      # Short headers don't have SCID
      scid = if hd.scid.datalen > 0
               scid_bytes = Bytes.new(hd.scid.datalen.to_i) { |i| hd.scid.data[i] }
               ConnectionID.new(scid_bytes)
             else
               nil
             end

      header = Header.new(
        dcid: ConnectionID.new(dcid_bytes),
        scid: scid,
        packet_number: hd.pkt_num,
        token: nil, # Short headers don't have tokens
        version: hd.version,
        type: hd.type,
        flags: hd.flags
      )

      {header, consumed.to_i32}
    end
  end
end
