require "../spec_helper"

describe Ngtcp2::TransportParams do
  it "has the defaults of RFC 9000" do
    params = Ngtcp2::TransportParams.new
    params.initial_max_data.should eq 0
    params.max_idle_timeout.should be_nil
    params.max_udp_payload_size.should eq 65_527
    params.active_connection_id_limit.should eq 2
    params.ack_delay_exponent.should eq 3
    params.max_ack_delay.should eq 25.milliseconds
    params.max_datagram_frame_size.should eq 0
    params.disable_active_migration?.should be_false
    params.stateless_reset_token.should be_nil
    params.original_destination_connection_id.should be_nil
  end

  it "passes on everything" do
    params = Ngtcp2::TransportParams.new
    params.initial_max_data = 1
    params.initial_max_stream_data_bidi_local = 2
    params.initial_max_stream_data_bidi_remote = 3
    params.initial_max_stream_data_uni = 4
    params.initial_max_streams_bidi = 5
    params.initial_max_streams_uni = 6
    params.max_udp_payload_size = 1300
    params.active_connection_id_limit = 7
    params.ack_delay_exponent = 8
    params.max_ack_delay = 9.milliseconds
    params.max_datagram_frame_size = 10
    params.disable_active_migration = true
    params.grease_quic_bit = true
    params.max_idle_timeout = 11.seconds
    native = params.to_native
    {native.initial_max_data, native.initial_max_stream_data_bidi_local, native.initial_max_stream_data_bidi_remote,
     native.initial_max_stream_data_uni, native.initial_max_streams_bidi, native.initial_max_streams_uni, native.max_udp_payload_size,
     native.active_connection_id_limit, native.ack_delay_exponent, native.max_ack_delay, native.max_datagram_frame_size,
     native.disable_active_migration, native.grease_quic_bit, native.max_idle_timeout}.should eq(
      {1, 2, 3, 4, 5, 6, 1300, 7, 8, 9_000_000, 10, 1, 1, 11_000_000_000})
    {params.initial_max_stream_data_bidi_local, params.initial_max_stream_data_bidi_remote, params.initial_max_stream_data_uni,
     params.initial_max_streams_bidi, params.initial_max_streams_uni, params.max_ack_delay}.should eq({2, 3, 4, 5, 6, 9.milliseconds})
  end

  # Peers can send any value. This used to overflow.
  it "represents the longest idle timeout" do
    native = Ngtcp2::TransportParams.new.to_native
    native.max_idle_timeout = UInt64::MAX
    Ngtcp2::TransportParams.new(native).max_idle_timeout.should_not(be_nil).total_seconds.should be_close(1.8446744073e10, 1)
  end

  it "rejects impossible values" do
    params = Ngtcp2::TransportParams.new
    expect_raises(ArgumentError) { params.initial_max_data = 1_u64 << 62 }
    expect_raises(ArgumentError) { params.initial_max_stream_data_uni = -1 }
    expect_raises(ArgumentError) { params.initial_max_streams_bidi = (1_u64 << 60) + 1 }
    expect_raises(ArgumentError) { params.max_udp_payload_size = 1199 }
    expect_raises(ArgumentError) { params.active_connection_id_limit = 1 }
    expect_raises(ArgumentError) { params.active_connection_id_limit = 9 }
    expect_raises(ArgumentError) { params.ack_delay_exponent = 21 }
    expect_raises(ArgumentError) { params.max_ack_delay = 16_384.milliseconds }
    expect_raises(ArgumentError) { params.max_idle_timeout = -1.seconds }
    expect_raises(ArgumentError) { params.max_idle_timeout = Time::Span::MAX }
  end
end
