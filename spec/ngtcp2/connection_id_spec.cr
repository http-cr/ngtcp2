require "../spec_helper"

describe Ngtcp2::ConnectionID do
  describe ".new" do
    it "creates a ConnectionID from bytes" do
      bytes = Bytes[0x01, 0x02, 0x03, 0x04]
      cid = Ngtcp2::ConnectionID.new(bytes)
      cid.size.should eq(4)
      cid.to_bytes.should eq(bytes)
    end

    it "raises on empty bytes" do
      expect_raises(ArgumentError, "CID cannot be empty") do
        Ngtcp2::ConnectionID.new(Bytes.empty)
      end
    end

    it "raises on bytes too long" do
      bytes = Bytes.new(21, &.to_u8)
      expect_raises(ArgumentError, /CID too long/) do
        Ngtcp2::ConnectionID.new(bytes)
      end
    end

    it "accepts maximum length CID" do
      bytes = Bytes.new(20, &.to_u8)
      cid = Ngtcp2::ConnectionID.new(bytes)
      cid.size.should eq(20)
    end
  end

  describe ".generate" do
    it "generates CID with seed pattern" do
      cid = Ngtcp2::ConnectionID.generate(seed: 0x01_u8, length: 4)
      cid.to_bytes.should eq(Bytes[0x01, 0x02, 0x03, 0x04])
    end

    it "generates CID with default length" do
      cid = Ngtcp2::ConnectionID.generate(seed: 0x0A_u8)
      cid.size.should eq(8)
      cid.to_bytes[0].should eq(0x0A)
      cid.to_bytes[7].should eq(0x11) # 0x0A + 7
    end

    it "handles seed wraparound" do
      cid = Ngtcp2::ConnectionID.generate(seed: 0xFF_u8, length: 2)
      cid.to_bytes.should eq(Bytes[0xFF, 0x00])
    end

    it "raises on invalid length" do
      expect_raises(ArgumentError, /Length must be 1-20/) do
        Ngtcp2::ConnectionID.generate(seed: 0x01_u8, length: 0)
      end

      expect_raises(ArgumentError, /Length must be 1-20/) do
        Ngtcp2::ConnectionID.generate(seed: 0x01_u8, length: 21)
      end
    end
  end

  describe ".random" do
    it "generates random CID with specified length" do
      cid = Ngtcp2::ConnectionID.random(length: 8)
      cid.size.should eq(8)
    end

    it "generates different random CIDs" do
      cid1 = Ngtcp2::ConnectionID.random(length: 8)
      cid2 = Ngtcp2::ConnectionID.random(length: 8)
      # Extremely unlikely to be equal
      cid1.should_not eq(cid2)
    end

    it "uses default length" do
      cid = Ngtcp2::ConnectionID.random
      cid.size.should eq(8)
    end

    it "raises on invalid length" do
      expect_raises(ArgumentError, /Length must be 1-20/) do
        Ngtcp2::ConnectionID.random(length: 0)
      end
    end
  end

  describe "#size" do
    it "returns correct size" do
      cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x03])
      cid.size.should eq(3)
    end
  end

  describe "#to_bytes" do
    it "returns a copy of the bytes" do
      original = Bytes[0x01, 0x02, 0x03, 0x04]
      cid = Ngtcp2::ConnectionID.new(original)
      copy = cid.to_bytes
      copy.should eq(original)
      # Verify it's a copy by modifying the copy
      copy[0] = 0xFF_u8
      cid.to_bytes[0].should eq(0x01) # Original unchanged
    end
  end

  describe "#to_hex" do
    it "converts to uppercase hex string" do
      cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x0A, 0xFF, 0x00])
      cid.to_hex.should eq("010AFF00")
    end

    it "handles all zero bytes" do
      cid = Ngtcp2::ConnectionID.new(Bytes[0x00, 0x00, 0x00, 0x00])
      cid.to_hex.should eq("00000000")
    end
  end

  describe "#<=>" do
    it "compares CIDs lexicographically" do
      cid1 = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02])
      cid2 = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x03])
      cid3 = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02])

      (cid1 < cid2).should be_true
      (cid2 > cid1).should be_true
      (cid1 <=> cid3).should eq(0)
    end

    it "handles different lengths" do
      cid1 = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02])
      cid2 = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x03])

      (cid1 < cid2).should be_true
    end
  end

  describe "#==" do
    it "compares equality correctly" do
      cid1 = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x03])
      cid2 = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x03])
      cid3 = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x04])

      cid1.should eq(cid2)
      cid1.should_not eq(cid3)
    end
  end

  describe "#hash" do
    it "produces consistent hashes for equal CIDs" do
      cid1 = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x03])
      cid2 = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x03])

      cid1.hash.should eq(cid2.hash)
    end

    it "can be used in hash collections" do
      cid1 = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02])
      cid2 = Ngtcp2::ConnectionID.new(Bytes[0x03, 0x04])

      hash = {cid1 => "value1", cid2 => "value2"}
      hash[cid1].should eq("value1")
      hash[cid2].should eq("value2")
    end
  end

  describe "#data" do
    it "mutates underlying CID bytes in place" do
      cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x03, 0x04])
      cid.data[0] = 0xAA_u8
      cid.data[3] = 0xBB_u8

      cid.to_bytes.should eq(Bytes[0xAA, 0x02, 0x03, 0xBB])
      cid.to_unsafe.value.data[0].should eq(0xAA)
      cid.to_unsafe.value.data[3].should eq(0xBB)
    end
  end

  describe "#to_unsafe" do
    it "returns a valid pointer for FFI calls" do
      cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x03, 0x04])
      ptr = cid.to_unsafe

      ptr.should_not be_nil
      ptr.value.datalen.should eq(4)
      ptr.value.data[0].should eq(0x01)
      ptr.value.data[1].should eq(0x02)
      ptr.value.data[2].should eq(0x03)
      ptr.value.data[3].should eq(0x04)
    end
  end

  describe "#inspect" do
    it "shows hex representation" do
      cid = Ngtcp2::ConnectionID.new(Bytes[0xDE, 0xAD, 0xBE, 0xEF])
      cid.inspect.should eq("ConnectionID(0xDEADBEEF)")
    end
  end

  describe "#to_s" do
    it "shows hex representation with 0x prefix" do
      cid = Ngtcp2::ConnectionID.new(Bytes[0xCA, 0xFE])
      cid.to_s.should eq("0xCAFE")
    end
  end
end
