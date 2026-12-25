require "../spec_helper"

describe Ngtcp2::Settings do
  it "has the defaults of ngtcp2" do
    settings = Ngtcp2::Settings.new
    settings.congestion_control.cubic?.should be_true
    settings.initial_rtt.should eq 333.milliseconds
    settings.handshake_timeout.should be_nil
    settings.max_tx_udp_payload_size.should eq 1452
    settings.udp_payload_size_shaping?.should be_true
    settings.pmtud?.should be_true
    settings.original_version.should be_nil
  end

  it "passes on everything" do
    settings = Ngtcp2::Settings.new
    settings.congestion_control = :bbr
    settings.initial_rtt = 50.milliseconds
    settings.max_tx_udp_payload_size = 9000
    settings.udp_payload_size_shaping = false
    settings.max_window = 1
    settings.max_stream_window = 2
    settings.ack_threshold = 3
    settings.handshake_timeout = 4.seconds
    settings.pmtud = false
    settings.pmtud_probes = {1300, 9000}
    settings.preferred_versions = {1_u32}
    settings.available_versions = {1_u32, 0x6b3343cf_u32}
    settings.original_version = 5_u32
    settings.initial_packet_number = 6
    settings.glitch_rate_limit_burst = 7
    settings.glitch_rate_limit = 8
    native = settings.to_native
    {native.cc_algo, native.initial_rtt, native.max_tx_udp_payload_size, native.no_tx_udp_payload_size_shaping, native.max_window,
     native.max_stream_window, native.ack_thresh, native.handshake_timeout, native.no_pmtud, native.original_version,
     native.initial_pkt_num, native.glitch_ratelim_burst, native.glitch_ratelim_rate}.should eq(
      {Ngtcp2::CongestionControl::BBR, 50_000_000, 9000, 1, 1, 2, 3, 4_000_000_000, 1, 5, 6, 7, 8})
    Slice.new(native.pmtud_probes, native.pmtud_probeslen).to_a.should eq [1300, 9000]
    Slice.new(native.preferred_versions, native.preferred_versionslen).to_a.should eq [1]
    Slice.new(native.available_versions, native.available_versionslen).to_a.should eq [1, 0x6b3343cf]
    {settings.congestion_control.bbr?, settings.max_window, settings.max_stream_window, settings.ack_threshold, settings.handshake_timeout,
     settings.pmtud?, settings.udp_payload_size_shaping?, settings.original_version, settings.initial_packet_number,
     settings.glitch_rate_limit_burst, settings.glitch_rate_limit}.should eq({true, 1, 2, 3, 4.seconds, false, false, 5, 6, 7, 8})
    settings.handshake_timeout = nil
    settings.to_native.handshake_timeout.should eq UInt64::MAX
  end

  # ngtcp2 aborts the process for these.
  it "rejects impossible values" do
    settings = Ngtcp2::Settings.new
    expect_raises(ArgumentError) { settings.initial_rtt = 0.seconds }
    expect_raises(ArgumentError) { settings.max_tx_udp_payload_size = 1199 }
    expect_raises(ArgumentError) { settings.max_tx_udp_payload_size = 65_528 }
    expect_raises(ArgumentError) { settings.max_window = 1_u64 << 62 }
    expect_raises(ArgumentError) { settings.max_stream_window = -1 }
    expect_raises(ArgumentError) { settings.ack_threshold = 0 }
    expect_raises(ArgumentError) { settings.handshake_timeout = -1.seconds }
    expect_raises(ArgumentError) { settings.pmtud_probes = {1200} }
    expect_raises(ArgumentError) { settings.preferred_versions = {5_u32} }
    expect_raises(ArgumentError) { settings.available_versions = {5_u32} }
    expect_raises(ArgumentError) { settings.initial_packet_number = Int32::MAX.to_i64 + 1 }
  end
end
