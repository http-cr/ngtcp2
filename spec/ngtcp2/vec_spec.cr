require "../spec_helper"

describe Ngtcp2::Vec do
  describe ".new" do
    it "creates a Vec from bytes" do
      data = Bytes[0x01, 0x02, 0x03, 0x04]
      vec = Ngtcp2::Vec.new(data)
      vec.size.should eq(4)
    end

    it "creates a Vec from empty bytes" do
      data = Bytes.empty
      vec = Ngtcp2::Vec.new(data)
      vec.size.should eq(0)
    end

    it "creates a Vec from large data" do
      data = Bytes.new(10000) { |i| (i % 256).to_u8 }
      vec = Ngtcp2::Vec.new(data)
      vec.size.should eq(10000)
    end
  end

  describe "#size" do
    it "returns the correct size" do
      data = Bytes[0xAA, 0xBB, 0xCC]
      vec = Ngtcp2::Vec.new(data)
      vec.size.should eq(3)
    end

    it "returns 0 for empty buffer" do
      vec = Ngtcp2::Vec.new(Bytes.empty)
      vec.size.should eq(0)
    end
  end

  describe "#base" do
    it "returns a valid pointer" do
      data = Bytes[0x01, 0x02]
      vec = Ngtcp2::Vec.new(data)
      base = vec.base

      base.should_not be_nil
      base[0].should eq(0x01)
      base[1].should eq(0x02)
    end
  end

  describe "#to_unsafe" do
    it "returns a valid pointer for FFI calls" do
      data = Bytes[0x11, 0x22, 0x33]
      vec = Ngtcp2::Vec.new(data)
      ptr = vec.to_unsafe

      ptr.should_not be_nil
      ptr.null?.should be_false
      ptr.value.len.should eq(3)
      ptr.value.base[0].should eq(0x11)
    end
  end

  describe ".from_slices" do
    it "creates an array of Vecs from multiple slices" do
      slices = [
        Bytes[0x01, 0x02],
        Bytes[0x03, 0x04, 0x05],
        Bytes[0x06],
      ]

      vecs = Ngtcp2::Vec.from_slices(slices)

      vecs.size.should eq(3)
      vecs[0].len.should eq(2)
      vecs[1].len.should eq(3)
      vecs[2].len.should eq(1)
    end

    it "handles empty array" do
      vecs = Ngtcp2::Vec.from_slices([] of Bytes)
      vecs.should be_empty
    end

    it "handles array with empty slices" do
      slices = [
        Bytes.empty,
        Bytes[0x01],
        Bytes.empty,
      ]

      vecs = Ngtcp2::Vec.from_slices(slices)

      vecs.size.should eq(3)
      vecs[0].len.should eq(0)
      vecs[1].len.should eq(1)
      vecs[2].len.should eq(0)
    end

    it "vecs reference original slice data" do
      slices = [Bytes[0xAA, 0xBB], Bytes[0xCC, 0xDD]]
      vecs = Ngtcp2::Vec.from_slices(slices)

      vecs[0].base[0].should eq(0xAA)
      vecs[0].base[1].should eq(0xBB)
      vecs[1].base[0].should eq(0xCC)
      vecs[1].base[1].should eq(0xDD)
    end

    it "can be used for scatter/gather I/O" do
      # Simulate preparing multiple buffers for ngtcp2_conn_writev_stream
      header = Bytes[0x01, 0x02]
      payload = Bytes[0x03, 0x04, 0x05]
      footer = Bytes[0x06]

      slices = [header, payload, footer]
      vecs = Ngtcp2::Vec.from_slices(slices)

      # Verify total size
      total_size = vecs.sum(&.len.to_i)
      total_size.should eq(6)

      # Verify all data is accessible
      vecs[0].base[0].should eq(0x01)
      vecs[1].base[0].should eq(0x03)
      vecs[2].base[0].should eq(0x06)
    end
  end
end
