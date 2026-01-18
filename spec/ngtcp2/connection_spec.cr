require "spec"
require "../spec_helper"

describe Ngtcp2::Connection do
  it "raises on null handle" do
    expect_raises(ArgumentError, "null connection handle") do
      Ngtcp2::Connection.from_handle(Pointer(Void).null)
    end
  end

  it "creates from valid handle" do
    # Create a mock handle (not null)
    mock_handle = Pointer(Void).new(0x1234_u64)
    connection = Ngtcp2::Connection.from_handle(mock_handle)
    connection.should_not be_nil
  end

  it "tracks destroyed state" do
    mock_handle = Pointer(Void).new(0x1234_u64)
    connection = Ngtcp2::Connection.from_handle(mock_handle)

    connection.destroyed?.should be_false
  end

  it "provides to_unsafe for FFI integration" do
    mock_handle = Pointer(Void).new(0x1234_u64)
    connection = Ngtcp2::Connection.from_handle(mock_handle)

    unsafe_ptr = connection.to_unsafe
    unsafe_ptr.should_not be_nil
    unsafe_ptr.address.should eq(0x1234_u64)
  end

  describe "state query methods" do
    it "responds to handshake_completed?" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      # This will likely segfault on a mock handle, so we just verify the method exists
      connection.responds_to?(:handshake_completed?).should be_true
    end

    it "responds to in_closing_period?" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:in_closing_period?).should be_true
    end

    it "responds to in_draining_period?" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:in_draining_period?).should be_true
    end

    it "responds to server?" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:server?).should be_true
    end
  end

  describe "connection info" do
    it "responds to connection_info" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:connection_info).should be_true
    end

    it "responds to client_chosen_version" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:client_chosen_version).should be_true
    end

    it "responds to negotiated_version" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:negotiated_version).should be_true
    end
  end

  describe "flow control" do
    it "responds to max_data_left" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:max_data_left).should be_true
    end

    it "responds to streams_bidi_left" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:streams_bidi_left).should be_true
    end

    it "responds to streams_uni_left" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:streams_uni_left).should be_true
    end

    it "responds to cwnd_left" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:cwnd_left).should be_true
    end
  end

  describe "timing" do
    it "responds to expiry" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:expiry).should be_true
    end

    it "responds to handle_expiry" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:handle_expiry).should be_true
    end

    it "responds to pto" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:pto).should be_true
    end
  end

  describe "connection close" do
    it "responds to write_connection_close" do
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      connection.responds_to?(:write_connection_close).should be_true
    end
  end
end
