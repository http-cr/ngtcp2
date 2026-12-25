require "./spec_helper"

describe Ngtcp2 do
  it "knows its versions" do
    Ngtcp2::VERSION.should match(/\A\d+\.\d+\.\d+\z/)
    File.read("#{__DIR__}/../shard.yml").should contain "version: #{Ngtcp2::VERSION}\n"
    Ngtcp2.library_version.should match(/\A1\.\d+\.\d+/)
    Ngtcp2.supported_version?(Ngtcp2::QUIC_V1).should be_true
    Ngtcp2.supported_version?(Ngtcp2::QUIC_V2).should be_true
    Ngtcp2.supported_version?(5).should be_false
    Ngtcp2.reserved_version?(Ngtcp2::Packet::GREASE_VERSION).should be_true
    Ngtcp2.reserved_version?(1).should be_false
  end

  it "has a clock that does not run backwards" do
    times = Array.new(1000) { Ngtcp2.timestamp }
    times.should eq times.sort
    times.first.should be > 0
    start = Ngtcp2.timestamp
    sleep 2.milliseconds
    (Ngtcp2.timestamp - start).should be >= 2_000_000
  end
end
