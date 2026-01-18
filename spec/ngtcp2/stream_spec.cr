require "../spec_helper"

# Mock connection class for testing Stream without full QUIC setup
private class MockConnection < Ngtcp2::Connection
  def initialize
    # Create a non-null pointer to satisfy Connection validation
    # We allocate a single byte - just enough for the pointer to be non-null
    handle = Pointer(UInt8).malloc(1).as(Pointer(Ngtcp2::LibNgtcp2::Conn))
    @handle = handle
    @user_data = Pointer(Void).null
    @owns_handle = false
  end
end

describe Ngtcp2::Stream do
  describe "Direction enum" do
    it "has Bidi direction" do
      Ngtcp2::Stream::Direction::Bidi.should_not be_nil
    end

    it "has Uni direction" do
      Ngtcp2::Stream::Direction::Uni.should_not be_nil
    end
  end

  describe ".new" do
    it "creates a stream with connection and stream ID" do
      conn = MockConnection.new
      stream = Ngtcp2::Stream.new(conn, 42_i64)

      stream.stream_id.should eq(42_i64)
    end
  end

  describe "#stream_id" do
    it "returns the stream ID" do
      conn = MockConnection.new
      stream = Ngtcp2::Stream.new(conn, 123_i64)

      stream.stream_id.should eq(123_i64)
    end
  end

  describe "#to_unsafe" do
    it "returns the stream ID as Int64" do
      conn = MockConnection.new
      stream = Ngtcp2::Stream.new(conn, 456_i64)

      stream.to_unsafe.should eq(456_i64)
    end
  end

  describe "#inspect" do
    it "includes stream ID in output" do
      conn = MockConnection.new
      stream = Ngtcp2::Stream.new(conn, 789_i64)

      output = stream.inspect
      output.should contain("Stream")
      output.should contain("789")
    end
  end

  describe "#to_s" do
    it "includes stream ID in output" do
      conn = MockConnection.new
      stream = Ngtcp2::Stream.new(conn, 999_i64)

      output = stream.to_s
      output.should contain("Stream")
      output.should contain("999")
    end
  end

  describe "method existence" do
    it "responds to stream operation methods" do
      conn = MockConnection.new
      stream = Ngtcp2::Stream.new(conn, 1_i64)

      # Data operations
      stream.responds_to?(:write).should be_true

      # Flow control
      stream.responds_to?(:extend_max_offset).should be_true
      stream.responds_to?(:max_data_left).should be_true

      # Queries
      stream.responds_to?(:local?).should be_true
      stream.responds_to?(:loss_count).should be_true

      # Shutdown
      stream.responds_to?(:shutdown).should be_true
      stream.responds_to?(:shutdown_write).should be_true
      stream.responds_to?(:shutdown_read).should be_true

      # User data
      stream.responds_to?(:user_data=).should be_true
      stream.responds_to?(:user_data).should be_true
    end
  end
end
