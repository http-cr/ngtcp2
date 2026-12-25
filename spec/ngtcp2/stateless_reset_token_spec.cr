require "../spec_helper"

describe Ngtcp2::StatelessResetToken do
  it "is 16 bytes that are not printed" do
    bytes = Bytes.new(16, &.to_u8)
    token = Ngtcp2::StatelessResetToken.new(bytes)
    token.bytes.should eq bytes
    token.should eq Ngtcp2::StatelessResetToken.new(bytes)
    token.should_not eq Ngtcp2::StatelessResetToken.random
    token.hash.should eq Ngtcp2::StatelessResetToken.new(bytes).hash
    "#{token} #{token.inspect}".should_not contain "0"
    expect_raises(ArgumentError) { Ngtcp2::StatelessResetToken.new(Bytes.new(15)) }
    Ngtcp2::StatelessResetToken.random.should_not eq Ngtcp2::StatelessResetToken.random
  end
end
