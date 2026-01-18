require "../spec_helper"

describe Ngtcp2::Packet do
  describe "VersionCID" do
    it "stores version and connection IDs" do
      dcid = Bytes[0x01, 0x02, 0x03]
      scid = Bytes[0x04, 0x05, 0x06]
      vcid = Ngtcp2::Packet::VersionCID.new(0x00000001_u32, dcid, scid)

      vcid.version.should eq(0x00000001_u32)
      vcid.dcid.should eq(dcid)
      vcid.scid.should eq(scid)
    end
  end

  describe ".write_stateless_reset" do
    it "writes a stateless reset packet" do
      buffer = Bytes.new(1500)
      token = Random::Secure.random_bytes(16)
      rand = Random::Secure.random_bytes(8)

      written = Ngtcp2::Packet.write_stateless_reset(buffer, token, rand)

      written.should be_a(Int32)
      if w = written
        w.should be > 0
        w.should be <= buffer.size
      end
    end

    it "requires 16-byte token" do
      buffer = Bytes.new(1500)
      invalid_token = Bytes.new(8) # Too short
      rand = Bytes.new(8)

      expect_raises(ArgumentError, "Token must be 16 bytes") do
        Ngtcp2::Packet.write_stateless_reset(buffer, invalid_token, rand)
      end
    end
  end

  describe ".write_version_negotiation" do
    it "writes a version negotiation packet" do
      buffer = Bytes.new(1500)
      dcid = Bytes[0x01, 0x02, 0x03, 0x04]
      scid = Bytes[0x05, 0x06, 0x07, 0x08]
      versions = [Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1]

      written = Ngtcp2::Packet.write_version_negotiation(buffer, dcid, scid, versions)

      written.should be_a(Int32)
      written.as(Int32).should be > 0
    end
  end

  describe ".write_retry" do
    it "writes a retry packet" do
      buffer = Bytes.new(1500)
      dcid = Ngtcp2::ConnectionID.random(8)
      scid = Ngtcp2::ConnectionID.random(8)
      odcid = Ngtcp2::ConnectionID.random(8)
      token = Random::Secure.random_bytes(32)

      written = Ngtcp2::Packet.write_retry(
        buffer,
        Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1,
        dcid,
        scid,
        odcid,
        token
      )

      written.should be_a(Int32)
      written.as(Int32).should be > 0
    end
  end

  describe ".decode_version_cid" do
    it "decodes version and CIDs from packet" do
      # Create a minimal Initial packet with version negotiation info
      # Format: flags(1) + version(4) + dcid_len(1) + dcid + scid_len(1) + scid
      dcid = Bytes[0x01, 0x02, 0x03, 0x04]
      scid = Bytes[0x05, 0x06, 0x07, 0x08]

      packet = Bytes.new(256)
      offset = 0

      # Long header flag (Initial)
      packet[offset] = 0xc0_u8
      offset += 1

      # Version (v1)
      version = Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1
      packet[offset] = ((version >> 24) & 0xFF).to_u8
      packet[offset + 1] = ((version >> 16) & 0xFF).to_u8
      packet[offset + 2] = ((version >> 8) & 0xFF).to_u8
      packet[offset + 3] = (version & 0xFF).to_u8
      offset += 4

      # DCID length
      packet[offset] = dcid.size.to_u8
      offset += 1

      # DCID
      dcid.each_with_index do |byte, i|
        packet[offset + i] = byte
      end
      offset += dcid.size

      # SCID length
      packet[offset] = scid.size.to_u8
      offset += 1

      # SCID
      scid.each_with_index do |byte, i|
        packet[offset + i] = byte
      end
      offset += scid.size

      # Decode it
      vcid = Ngtcp2::Packet.decode_version_cid(packet[0, offset])

      vcid.should_not be_nil
      if v = vcid
        v.version.should eq(version)
        v.dcid.should eq(dcid)
        v.scid.should eq(scid)
      end
    end
  end

  describe ".decode_header_long" do
    it "decodes long header packet" do
      # Create a minimal Initial packet
      dcid = Bytes[0x01, 0x02, 0x03, 0x04]
      scid = Bytes[0x05, 0x06, 0x07, 0x08]

      packet = Bytes.new(256)
      offset = 0

      # Long header flag (Initial, packet number length = 1)
      packet[offset] = 0xc0_u8
      offset += 1

      # Version
      version = Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1
      packet[offset] = ((version >> 24) & 0xFF).to_u8
      packet[offset + 1] = ((version >> 16) & 0xFF).to_u8
      packet[offset + 2] = ((version >> 8) & 0xFF).to_u8
      packet[offset + 3] = (version & 0xFF).to_u8
      offset += 4

      # DCID
      packet[offset] = dcid.size.to_u8
      offset += 1
      dcid.each_with_index { |byte, i| packet[offset + i] = byte }
      offset += dcid.size

      # SCID
      packet[offset] = scid.size.to_u8
      offset += 1
      scid.each_with_index { |byte, i| packet[offset + i] = byte }
      offset += scid.size

      # Token length (0)
      packet[offset] = 0_u8
      offset += 1

      # Length (variable-length integer encoding: 2 bytes for length 100)
      packet[offset] = 0x40_u8
      packet[offset + 1] = 100_u8
      offset += 2

      # Packet number (1 byte)
      packet[offset] = 0x00_u8
      offset += 1

      # Decode it
      result = Ngtcp2::Packet.decode_header_long(packet[0, offset])

      result.should_not be_nil
      if r = result
        hd, consumed = r
        hd.version.should eq(version)
        consumed.should be > 0
      end
    end
  end

  describe ".decode_header_short" do
    it "decodes short header packet" do
      # Create a minimal 1-RTT packet (short header)
      dcid = Bytes[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]

      packet = Bytes.new(256)
      offset = 0

      # Short header flag (spin bit = 0, key phase = 0, packet number length = 1)
      packet[offset] = 0x40_u8
      offset += 1

      # DCID (no length field in short header, uses connection-negotiated length)
      dcid.each_with_index { |byte, i| packet[offset + i] = byte }
      offset += dcid.size

      # Packet number (1 byte)
      packet[offset] = 0x00_u8
      offset += 1

      # Decode it with DCID length
      result = Ngtcp2::Packet.decode_header_short(packet[0, offset], dcid.size)

      result.should_not be_nil
      if r = result
        hd, consumed = r
        # Just verify it decoded without error
        hd.should be_a(Ngtcp2::Packet::Header)
        consumed.should be > 0
      end
    end
  end
end
