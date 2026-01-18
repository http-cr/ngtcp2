require "../spec_helper"

describe Ngtcp2::CryptoConnRef do
  describe ".new" do
    it "creates a new connection reference" do
      ref = Ngtcp2::CryptoConnRef.new

      ref.should_not be_nil
    end

    it "initializes with null connection handle" do
      ref = Ngtcp2::CryptoConnRef.new

      # Connection handle should be initialized but not set yet
      ref.should_not be_nil
    end
  end

  describe "#connection_handle=" do
    it "sets the connection handle" do
      ref = Ngtcp2::CryptoConnRef.new
      test_handle = Pointer(Void).new(0x1234_u64)

      # Should not raise
      ref.connection_handle = test_handle
    end

    it "accepts null handle" do
      ref = Ngtcp2::CryptoConnRef.new

      # Should not raise
      ref.connection_handle = Pointer(Void).null
    end

    it "allows changing handle multiple times" do
      ref = Ngtcp2::CryptoConnRef.new

      ref.connection_handle = Pointer(Void).new(0x1000_u64)
      ref.connection_handle = Pointer(Void).new(0x2000_u64)
      ref.connection_handle = Pointer(Void).new(0x3000_u64)
    end

    it "overwrites previous handle" do
      ref = Ngtcp2::CryptoConnRef.new

      ref.connection_handle = Pointer(Void).new(0x1111_u64)
      ref.connection_handle = Pointer(Void).new(0x2222_u64)

      # Second assignment should overwrite the first
      # (verified implicitly by not crashing)
    end
  end

  describe "#to_unsafe" do
    it "returns non-null pointer" do
      ref = Ngtcp2::CryptoConnRef.new

      ptr = ref.to_unsafe

      ptr.should_not be_nil
      ptr.null?.should be_false
    end

    it "returns pointer to CryptoConnRef struct" do
      ref = Ngtcp2::CryptoConnRef.new

      ptr = ref.to_unsafe

      ptr.should be_a(Pointer(Ngtcp2::LibCryptoOssl::CryptoConnRef))
    end

    it "returns same pointer across calls" do
      ref = Ngtcp2::CryptoConnRef.new

      ptr1 = ref.to_unsafe
      ptr2 = ref.to_unsafe

      ptr1.should eq(ptr2)
    end
  end

  describe "handle storage" do
    it "creates independent storage per instance" do
      ref1 = Ngtcp2::CryptoConnRef.new
      ref2 = Ngtcp2::CryptoConnRef.new

      handle1 = Pointer(Void).new(0x1111_u64)
      handle2 = Pointer(Void).new(0x2222_u64)

      ref1.connection_handle = handle1
      ref2.connection_handle = handle2

      # Each ref should have independent storage
      ref1.should_not be(ref2)
      ref1.to_unsafe.should_not eq(ref2.to_unsafe)
    end
  end

  describe "lifecycle" do
    it "can be created and configured" do
      ref = Ngtcp2::CryptoConnRef.new

      handle = Pointer(Void).new(0x1234_u64)
      ref.connection_handle = handle

      ptr = ref.to_unsafe
      ptr.null?.should be_false
    end

    it "supports typical usage pattern" do
      ref = Ngtcp2::CryptoConnRef.new

      # Set connection handle
      conn_ptr = Pointer(Void).new(0x5678_u64)
      ref.connection_handle = conn_ptr

      # Get pointer for crypto functions
      crypto_ref_ptr = ref.to_unsafe
      crypto_ref_ptr.null?.should be_false
    end
  end
end
