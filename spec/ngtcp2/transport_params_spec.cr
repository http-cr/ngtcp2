require "../spec_helper"

describe Ngtcp2::TransportParams do
  describe ".new" do
    it "creates TransportParams with ngtcp2 defaults" do
      params = Ngtcp2::TransportParams.new
      params.should_not be_nil
    end

    it "has reasonable default values" do
      params = Ngtcp2::TransportParams.new
      params.max_data.should be >= 0
      params.max_streams_bidi.should be >= 0
    end
  end

  describe "#max_idle_timeout" do
    it "sets and gets max idle timeout" do
      params = Ngtcp2::TransportParams.new
      timeout = 30.seconds
      params.max_idle_timeout(timeout)
      params.max_idle_timeout.should eq(timeout)
    end

    it "supports builder pattern" do
      params = Ngtcp2::TransportParams.new.max_idle_timeout(60.seconds)
      params.max_idle_timeout.should eq(60.seconds)
    end
  end

  describe "#max_streams" do
    it "sets and gets max bidirectional streams" do
      params = Ngtcp2::TransportParams.new
      params.max_streams_bidi(100_u64)
      params.max_streams_bidi.should eq(100_u64)
    end

    it "sets and gets max unidirectional streams" do
      params = Ngtcp2::TransportParams.new
      params.max_streams_uni(50_u64)
      params.max_streams_uni.should eq(50_u64)
    end

    it "supports builder pattern" do
      params = Ngtcp2::TransportParams.new
        .max_streams_bidi(200_u64)
        .max_streams_uni(100_u64)

      params.max_streams_bidi.should eq(200_u64)
      params.max_streams_uni.should eq(100_u64)
    end
  end

  describe "#max_stream_data" do
    it "sets and gets max stream data for bidi local" do
      params = Ngtcp2::TransportParams.new
      params.max_stream_data_bidi_local(1_048_576_u64)
      params.max_stream_data_bidi_local.should eq(1_048_576_u64)
    end

    it "sets and gets max stream data for bidi remote" do
      params = Ngtcp2::TransportParams.new
      params.max_stream_data_bidi_remote(2_097_152_u64)
      params.max_stream_data_bidi_remote.should eq(2_097_152_u64)
    end

    it "sets and gets max stream data for uni" do
      params = Ngtcp2::TransportParams.new
      params.max_stream_data_uni(524_288_u64)
      params.max_stream_data_uni.should eq(524_288_u64)
    end

    it "supports builder pattern" do
      params = Ngtcp2::TransportParams.new
        .max_stream_data_bidi_local(1_000_000_u64)
        .max_stream_data_bidi_remote(2_000_000_u64)
        .max_stream_data_uni(500_000_u64)

      params.max_stream_data_bidi_local.should eq(1_000_000_u64)
      params.max_stream_data_bidi_remote.should eq(2_000_000_u64)
      params.max_stream_data_uni.should eq(500_000_u64)
    end
  end

  describe "#max_data" do
    it "sets and gets max connection data" do
      params = Ngtcp2::TransportParams.new
      params.max_data(10_485_760_u64)
      params.max_data.should eq(10_485_760_u64)
    end

    it "supports builder pattern" do
      params = Ngtcp2::TransportParams.new.max_data(5_000_000_u64)
      params.max_data.should eq(5_000_000_u64)
    end
  end

  describe "#max_datagram_frame_size" do
    it "sets and gets max datagram frame size" do
      params = Ngtcp2::TransportParams.new
      params.max_datagram_frame_size(1200_u64)
      params.max_datagram_frame_size.should eq(1200_u64)
    end

    it "supports builder pattern" do
      params = Ngtcp2::TransportParams.new.max_datagram_frame_size(1400_u64)
      params.max_datagram_frame_size.should eq(1400_u64)
    end
  end

  describe "#original_dcid" do
    it "sets original DCID" do
      params = Ngtcp2::TransportParams.new
      cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x03, 0x04])
      params.original_dcid(cid)
      params.original_dcid_present?.should be_true
    end

    it "clears original DCID" do
      params = Ngtcp2::TransportParams.new
      cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02, 0x03, 0x04])
      params.original_dcid(cid)
      params.original_dcid_present?.should be_true

      params.clear_original_dcid
      params.original_dcid_present?.should be_false
    end

    it "supports builder pattern" do
      cid = Ngtcp2::ConnectionID.new(Bytes[0xAA, 0xBB, 0xCC, 0xDD])
      params = Ngtcp2::TransportParams.new.original_dcid(cid)
      params.original_dcid_present?.should be_true
    end

    it "defaults to not present" do
      params = Ngtcp2::TransportParams.new
      params.original_dcid_present?.should be_false
    end
  end

  describe "#grease_quic_bit" do
    it "sets grease QUIC bit" do
      params = Ngtcp2::TransportParams.new
      params.grease_quic_bit(true)
      params.grease_quic_bit?.should be_true

      params.grease_quic_bit(false)
      params.grease_quic_bit?.should be_false
    end

    it "supports builder pattern" do
      params = Ngtcp2::TransportParams.new.grease_quic_bit(true)
      params.grease_quic_bit?.should be_true
    end
  end

  describe "builder pattern chaining" do
    it "supports chaining multiple setters" do
      cid = Ngtcp2::ConnectionID.new(Bytes[0x01, 0x02])
      params = Ngtcp2::TransportParams.new
        .max_idle_timeout(30.seconds)
        .max_streams_bidi(100_u64)
        .max_streams_uni(50_u64)
        .max_stream_data_bidi_local(1_048_576_u64)
        .max_stream_data_bidi_remote(1_048_576_u64)
        .max_stream_data_uni(524_288_u64)
        .max_data(10_485_760_u64)
        .max_datagram_frame_size(1200_u64)
        .original_dcid(cid)
        .grease_quic_bit(false)

      params.max_idle_timeout.should eq(30.seconds)
      params.max_streams_bidi.should eq(100_u64)
      params.max_streams_uni.should eq(50_u64)
      params.max_stream_data_bidi_local.should eq(1_048_576_u64)
      params.max_stream_data_bidi_remote.should eq(1_048_576_u64)
      params.max_stream_data_uni.should eq(524_288_u64)
      params.max_data.should eq(10_485_760_u64)
      params.max_datagram_frame_size.should eq(1200_u64)
      params.original_dcid_present?.should be_true
      params.grease_quic_bit?.should be_false
    end
  end

  describe "#to_unsafe" do
    it "returns a valid pointer for FFI calls" do
      params = Ngtcp2::TransportParams.new
      ptr = params.to_unsafe

      ptr.should_not be_nil
      ptr.null?.should be_false
    end

    it "pointer reflects changes made through builder methods" do
      params = Ngtcp2::TransportParams.new
        .max_data(5_000_000_u64)

      ptr = params.to_unsafe
      ptr.value.initial_max_data.should eq(5_000_000_u64)
    end
  end
end
