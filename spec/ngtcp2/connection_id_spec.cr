require "../spec_helper"

describe Ngtcp2::ConnectionID do
  it "holds 0 to 20 bytes" do
    {0, 1, 20}.each do |size|
      id = Ngtcp2::ConnectionID.random(size)
      id.size.should eq size
      Ngtcp2::ConnectionID.new(id.bytes).should eq id
      Ngtcp2::ConnectionID.new(id.to_native).should eq id
    end
    expect_raises(ArgumentError) { Ngtcp2::ConnectionID.new(Bytes.new(21)) }
    expect_raises(ArgumentError) { Ngtcp2::ConnectionID.random(21) }
    expect_raises(ArgumentError) { Ngtcp2::ConnectionID.random(-1) }
  end

  it "is a key" do
    bytes = Bytes[1, 2, 3]
    routes = {Ngtcp2::ConnectionID.new(bytes) => 1}
    bytes[0] = 9
    routes[Ngtcp2::ConnectionID.new(Bytes[1, 2, 3])]?.should eq 1
    routes[Ngtcp2::ConnectionID.new(Bytes[1, 2, 3, 0])]?.should be_nil
    routes[Ngtcp2::ConnectionID::EMPTY]?.should be_nil
  end

  it "is random" do
    Array.new(100) { Ngtcp2::ConnectionID.random }.to_set.size.should eq 100
  end

  it "prints" do
    id = Ngtcp2::ConnectionID.new(Bytes[0, 0xab])
    id.to_s.should eq "00ab"
    id.inspect.should eq "Ngtcp2::ConnectionID(00ab)"
    id.to_a.should eq [0, 0xab]
  end
end
