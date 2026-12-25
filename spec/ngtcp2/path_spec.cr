require "../spec_helper"

describe Ngtcp2::Path do
  it "is a value" do
    local, remote = Socket::IPAddress.new("::1", 1), Socket::IPAddress.new("::1", 2)
    path = Ngtcp2::Path.new(local, remote)
    path.should eq Ngtcp2::Path.new(local, remote)
    path.should_not eq Ngtcp2::Path.new(remote, local)
    {path => 1}[Ngtcp2::Path.new(local, remote)]?.should eq 1
    Ngtcp2::Path.from(path.to_unsafe).should eq path
    path.to_s.should eq "[::1]:1 -> [::1]:2"
    expect_raises(ArgumentError) { Ngtcp2::Path.new(local, Socket::IPAddress.new("127.0.0.1", 2)) }
  end
end
