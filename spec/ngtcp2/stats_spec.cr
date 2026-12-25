require "../spec_helper"

describe Ngtcp2::Stats do
  # Used to overflow.
  it "has no round-trip time while ngtcp2 says UINT64_MAX" do
    native = Ngtcp2::LibNgtcp2::ConnInfo.new
    native.min_rtt = UInt64::MAX
    native.ssthresh = UInt64::MAX
    stats = Ngtcp2::Stats.new(native)
    stats.min_rtt.should be_nil
    stats.slow_start_threshold.should be_nil
    stats.to_s.should_not be_empty
  end
end
