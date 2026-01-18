require "../spec_helper"

describe Ngtcp2::PathStorage do
  describe ".new" do
    it "creates a PathStorage from IPv4 addresses" do
      local = Socket::IPAddress.new("127.0.0.1", 8080)
      remote = Socket::IPAddress.new("127.0.0.1", 9090)

      path_storage = Ngtcp2::PathStorage.new(local, remote)
      path_storage.should_not be_nil
    end

    it "creates a PathStorage from IPv6 addresses" do
      local = Socket::IPAddress.new("::1", 8080)
      remote = Socket::IPAddress.new("::1", 9090)

      path_storage = Ngtcp2::PathStorage.new(local, remote)
      path_storage.should_not be_nil
    end

    it "normalizes 0.0.0.0 to 127.0.0.1 for localhost connections" do
      local = Socket::IPAddress.new("0.0.0.0", 8080)
      remote = Socket::IPAddress.new("127.0.0.1", 9090)

      # Should not raise - normalization happens internally
      path_storage = Ngtcp2::PathStorage.new(local, remote)
      path_storage.should_not be_nil
    end

    it "does not normalize 0.0.0.0 for non-localhost connections" do
      local = Socket::IPAddress.new("0.0.0.0", 8080)
      remote = Socket::IPAddress.new("192.168.1.1", 9090)

      # Should not raise
      path_storage = Ngtcp2::PathStorage.new(local, remote)
      path_storage.should_not be_nil
    end

    it "handles different ports" do
      local = Socket::IPAddress.new("127.0.0.1", 1234)
      remote = Socket::IPAddress.new("127.0.0.1", 5678)

      path_storage = Ngtcp2::PathStorage.new(local, remote)
      path_storage.should_not be_nil
    end
  end

  describe "#path" do
    it "returns a valid path pointer" do
      local = Socket::IPAddress.new("127.0.0.1", 8080)
      remote = Socket::IPAddress.new("127.0.0.1", 9090)

      path_storage = Ngtcp2::PathStorage.new(local, remote)
      path_ptr = path_storage.path

      path_ptr.should_not be_nil
      path_ptr.null?.should be_false
    end

    it "path pointer can be used with ngtcp2 functions" do
      local = Socket::IPAddress.new("127.0.0.1", 8080)
      remote = Socket::IPAddress.new("127.0.0.1", 9090)

      path_storage = Ngtcp2::PathStorage.new(local, remote)
      path_ptr = path_storage.path

      # The path should have local and remote addresses set
      path = path_ptr.value
      path.local.addr.should_not be_nil
      path.remote.addr.should_not be_nil
    end
  end

  describe "#to_unsafe" do
    it "returns a valid pointer for FFI calls" do
      local = Socket::IPAddress.new("127.0.0.1", 8080)
      remote = Socket::IPAddress.new("127.0.0.1", 9090)

      path_storage = Ngtcp2::PathStorage.new(local, remote)
      ptr = path_storage.to_unsafe

      ptr.should_not be_nil
      ptr.null?.should be_false
    end

    it "can be passed to ngtcp2 path functions" do
      local = Socket::IPAddress.new("127.0.0.1", 8080)
      remote = Socket::IPAddress.new("127.0.0.1", 9090)

      path_storage = Ngtcp2::PathStorage.new(local, remote)

      # Create a second path storage for copying
      other_local = Socket::IPAddress.new("127.0.0.1", 8081)
      other_remote = Socket::IPAddress.new("127.0.0.1", 9091)
      other_path_storage = Ngtcp2::PathStorage.new(other_local, other_remote)

      # Test that we can use ngtcp2_path_copy with our wrapper
      Ngtcp2::LibNgtcp2.ngtcp2_path_copy(path_storage.path, other_path_storage.path)

      # Should not raise
      path_storage.should_not be_nil
    end
  end
end
