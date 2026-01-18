require "../spec_helper"

# Test struct for memory_spec
private struct MemoryTestStruct
  property value : Int32

  def initialize(@value : Int32)
  end
end

describe Ngtcp2::Memory do
  describe ".box" do
    it "boxes an object into a void pointer" do
      obj = "test string"
      ptr = Ngtcp2::Memory.box(obj)

      ptr.should_not be_nil
      ptr.null?.should be_false
    end

    it "boxes different types" do
      string_ptr = Ngtcp2::Memory.box("hello")
      int_ptr = Ngtcp2::Memory.box(42)
      array_ptr = Ngtcp2::Memory.box([1, 2, 3])

      string_ptr.null?.should be_false
      int_ptr.null?.should be_false
      array_ptr.null?.should be_false
    end
  end

  describe ".unbox" do
    it "unboxes a boxed object" do
      original = "test string"
      ptr = Ngtcp2::Memory.box(original)

      unboxed = Ngtcp2::Memory.unbox(String, ptr)

      unboxed.should eq(original)
    end

    it "returns nil for null pointer" do
      null_ptr = Pointer(Void).null

      result = Ngtcp2::Memory.unbox(String, null_ptr)

      result.should be_nil
    end

    it "preserves object type" do
      original = [1, 2, 3, 4, 5]
      ptr = Ngtcp2::Memory.box(original)

      unboxed = Ngtcp2::Memory.unbox(Array(Int32), ptr)

      unboxed.should eq(original)
      unboxed.should be_a(Array(Int32))
    end

    it "works with complex objects" do
      original = MemoryTestStruct.new(42)
      ptr = Ngtcp2::Memory.box(original)

      unboxed = Ngtcp2::Memory.unbox(MemoryTestStruct, ptr)

      unboxed.should_not be_nil
      if u = unboxed
        u.value.should eq(42)
      end
    end
  end

  describe ".unbox!" do
    it "unboxes a boxed object" do
      original = "test string"
      ptr = Ngtcp2::Memory.box(original)

      unboxed = Ngtcp2::Memory.unbox!(String, ptr)

      unboxed.should eq(original)
    end

    it "raises ArgumentError for null pointer" do
      null_ptr = Pointer(Void).null

      expect_raises(ArgumentError, /NULL pointer cannot be unboxed/) do
        Ngtcp2::Memory.unbox!(String, null_ptr)
      end
    end

    it "includes type name in error message" do
      null_ptr = Pointer(Void).null

      expect_raises(ArgumentError, /String/) do
        Ngtcp2::Memory.unbox!(String, null_ptr)
      end
    end
  end

  describe ".callback_guard" do
    it "executes the block successfully" do
      result = 0
      guarded = Ngtcp2::Memory.callback_guard(-1) do |_, _|
        result = 42
        0
      end

      guarded.call(Pointer(Void).null, LibC::SizeT.new(0))
      result.should eq(42)
    end

    it "returns block result on success" do
      guarded = Ngtcp2::Memory.callback_guard(-1) do |_, _|
        123
      end

      result = guarded.call(Pointer(Void).null, LibC::SizeT.new(0))
      result.should eq(123)
    end

    it "returns default value on exception" do
      guarded = Ngtcp2::Memory.callback_guard(-1) do |_, _|
        raise "test error"
        0
      end

      result = guarded.call(Pointer(Void).null, LibC::SizeT.new(0))
      result.should eq(-1)
    end

    it "passes parameters to block" do
      test_ptr = Pointer(Void).new(0x1234_u64)
      test_len = LibC::SizeT.new(42)

      captured_ptr : Pointer(Void)? = nil
      captured_len : LibC::SizeT? = nil

      guarded = Ngtcp2::Memory.callback_guard(0) do |ptr, len|
        captured_ptr = ptr
        captured_len = len
        0
      end

      guarded.call(test_ptr, test_len)

      captured_ptr.should eq(test_ptr)
      captured_len.should eq(test_len)
    end

    it "works with different return types" do
      int_guard = Ngtcp2::Memory.callback_guard(-1) { |_, _| 42 }
      int_result = int_guard.call(Pointer(Void).null, LibC::SizeT.new(0))
      int_result.should eq(42)

      zero_guard = Ngtcp2::Memory.callback_guard(0) { |_, _| 100 }
      zero_result = zero_guard.call(Pointer(Void).null, LibC::SizeT.new(0))
      zero_result.should eq(100)
    end
  end

  describe ".callback_guard_void" do
    it "executes the block successfully" do
      executed = false
      guarded = Ngtcp2::Memory.callback_guard_void do |_, _|
        executed = true
      end

      guarded.call(Pointer(Void).null, LibC::SizeT.new(0))
      executed.should be_true
    end

    it "swallows exceptions and returns nil" do
      guarded = Ngtcp2::Memory.callback_guard_void do |_, _|
        raise "test error"
      end

      # Should not raise
      result = guarded.call(Pointer(Void).null, LibC::SizeT.new(0))
      result.should be_nil
    end

    it "passes parameters to block" do
      test_ptr = Pointer(Void).new(0x1234_u64)
      test_len = LibC::SizeT.new(42)

      captured_ptr : Pointer(Void)? = nil
      captured_len : LibC::SizeT? = nil

      guarded = Ngtcp2::Memory.callback_guard_void do |ptr, len|
        captured_ptr = ptr
        captured_len = len
      end

      guarded.call(test_ptr, test_len)

      captured_ptr.should eq(test_ptr)
      captured_len.should eq(test_len)
    end
  end

  describe "box/unbox roundtrip" do
    it "preserves data through box/unbox cycle" do
      original_string = "Hello, QUIC!"
      ptr = Ngtcp2::Memory.box(original_string)
      unboxed = Ngtcp2::Memory.unbox!(String, ptr)

      unboxed.should eq(original_string)
    end

    it "works with callbacks objects" do
      callbacks = Ngtcp2::Callbacks.new(:client)
      ptr = Ngtcp2::Memory.box(callbacks)
      unboxed = Ngtcp2::Memory.unbox!(Ngtcp2::Callbacks, ptr)

      unboxed.should be(callbacks)
      unboxed.role.should eq(Ngtcp2::Callbacks::Role::Client)
    end
  end
end
