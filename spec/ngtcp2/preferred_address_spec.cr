require "../spec_helper"

describe Ngtcp2::PreferredAddress do
  it "keeps both addresses" do
    id, token = Ngtcp2::ConnectionID.random(5), Ngtcp2::StatelessResetToken.random
    v4, v6 = Socket::IPAddress.new("192.0.2.1", 1), Socket::IPAddress.new("2001:db8::1", 2)
    params = Ngtcp2::TransportParams.new
    params.preferred_address.should be_nil
    params.preferred_address = Ngtcp2::PreferredAddress.new(id, token, ipv4: v4, ipv6: v6)
    copy = params.preferred_address.should_not(be_nil)
    {copy.connection_id, copy.stateless_reset_token, copy.ipv4, copy.ipv6}.should eq({id, token, v4, v6})
    params.preferred_address = nil
    params.preferred_address.should be_nil
  end

  it "rejects nonsense" do
    id, token = Ngtcp2::ConnectionID.random(5), Ngtcp2::StatelessResetToken.random
    v4, v6 = Socket::IPAddress.new("192.0.2.1", 1), Socket::IPAddress.new("2001:db8::1", 2)
    expect_raises(ArgumentError) { Ngtcp2::PreferredAddress.new(id, token) }
    expect_raises(ArgumentError) { Ngtcp2::PreferredAddress.new(id, token, ipv4: v6) }
    expect_raises(ArgumentError) { Ngtcp2::PreferredAddress.new(id, token, ipv6: v4) }
    expect_raises(ArgumentError) { Ngtcp2::PreferredAddress.new(Ngtcp2::ConnectionID::EMPTY, token, ipv4: v4) }
  end
end
