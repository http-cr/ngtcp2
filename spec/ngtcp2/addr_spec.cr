require "../spec_helper"

describe Ngtcp2::Addr do
  describe "#initialize" do
    it "creates an empty Addr" do
      addr = Ngtcp2::Addr.new
      addr.should be_a(Ngtcp2::Addr)
      addr.addrlen.should eq(0)
    end

    it "creates from Socket::IPAddress" do
      ip = Socket::IPAddress.new("127.0.0.1", 8443)
      addr = Ngtcp2::Addr.new(ip)

      result = addr.to_ip_address
      result.address.should eq("127.0.0.1")
      result.port.should eq(8443)
    end

    it "handles IPv6 addresses" do
      ip = Socket::IPAddress.new("::1", 9090)
      addr = Ngtcp2::Addr.new(ip)

      result = addr.to_ip_address
      result.address.should eq("::1")
      result.port.should eq(9090)
    end
  end

  describe "#copy_from" do
    it "copies address data from another Addr" do
      source_ip = Socket::IPAddress.new("192.168.1.1", 9090)
      source = Ngtcp2::Addr.new(source_ip)

      dest = Ngtcp2::Addr.new
      dest.copy_from(source)

      result = dest.to_ip_address
      result.address.should eq("192.168.1.1")
      result.port.should eq(9090)
    end
  end

  describe "#copy_from_sockaddr" do
    it "copies from Socket::IPAddress" do
      ip = Socket::IPAddress.new("10.0.0.1", 443)
      addr = Ngtcp2::Addr.new
      addr.copy_from_sockaddr(ip)

      result = addr.to_ip_address
      result.address.should eq("10.0.0.1")
      result.port.should eq(443)
    end
  end

  describe "#to_s" do
    it "formats IPv4 address as string" do
      ip = Socket::IPAddress.new("127.0.0.1", 8443)
      addr = Ngtcp2::Addr.new(ip)

      addr.to_s.should eq("127.0.0.1:8443")
    end

    it "formats IPv6 address as string" do
      ip = Socket::IPAddress.new("::1", 8443)
      addr = Ngtcp2::Addr.new(ip)

      addr.to_s.should eq("::1:8443")
    end
  end
end
