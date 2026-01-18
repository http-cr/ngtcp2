require "../spec_helper"

describe Ngtcp2::Settings do
  describe ".new" do
    it "creates Settings with ngtcp2 defaults" do
      settings = Ngtcp2::Settings.new
      settings.should_not be_nil
    end

    it "has default congestion control algorithm" do
      settings = Ngtcp2::Settings.new
      # Default is CUBIC
      settings.congestion_control.should eq(Ngtcp2::LibNgtcp2::CCAlgo::CUBIC)
    end
  end

  describe "#congestion_control" do
    it "sets and gets congestion control algorithm" do
      settings = Ngtcp2::Settings.new
      settings.congestion_control(Ngtcp2::LibNgtcp2::CCAlgo::BBR)
      settings.congestion_control.should eq(Ngtcp2::LibNgtcp2::CCAlgo::BBR)
    end

    it "supports builder pattern" do
      settings = Ngtcp2::Settings.new
        .congestion_control(Ngtcp2::LibNgtcp2::CCAlgo::RENO)

      settings.congestion_control.should eq(Ngtcp2::LibNgtcp2::CCAlgo::RENO)
    end
  end

  describe "#max_tx_udp_payload_size" do
    it "sets and gets max UDP payload size" do
      settings = Ngtcp2::Settings.new
      settings.max_tx_udp_payload_size(1200)
      settings.max_tx_udp_payload_size.should eq(1200)
    end

    it "returns default when not set" do
      settings = Ngtcp2::Settings.new
      # Default should be DEFAULT_PACKET_BUFFER or similar
      settings.max_tx_udp_payload_size.should be > 0
    end

    it "supports builder pattern" do
      settings = Ngtcp2::Settings.new
        .max_tx_udp_payload_size(1300)

      settings.max_tx_udp_payload_size.should eq(1300)
    end
  end

  describe "#initial_timestamp" do
    it "sets and gets initial timestamp" do
      # ngtcp2 uses monotonic timestamps - get elapsed nanoseconds from a reference point
      reference = Time.instant
      ts = (Time.instant - reference).total_nanoseconds.to_u64
      settings = Ngtcp2::Settings.new
      settings.initial_timestamp(ts)
      settings.initial_timestamp.should eq(ts)
    end

    it "supports builder pattern" do
      ts = 123456_u64
      settings = Ngtcp2::Settings.new
        .initial_timestamp(ts)

      settings.initial_timestamp.should eq(ts)
    end
  end

  describe "#initial_rtt" do
    it "sets and gets initial RTT" do
      rtt = 25.milliseconds
      settings = Ngtcp2::Settings.new
      settings.initial_rtt(rtt)
      settings.initial_rtt.should eq(rtt)
    end

    it "supports builder pattern" do
      rtt = 50.milliseconds
      settings = Ngtcp2::Settings.new
        .initial_rtt(rtt)

      settings.initial_rtt.should eq(rtt)
    end
  end

  describe "#max_window" do
    it "sets and gets max window" do
      settings = Ngtcp2::Settings.new
      settings.max_window(10_000_000_u64)
      settings.max_window.should eq(10_000_000_u64)
    end

    it "supports builder pattern" do
      settings = Ngtcp2::Settings.new
        .max_window(5_000_000_u64)

      settings.max_window.should eq(5_000_000_u64)
    end
  end

  describe "#max_stream_window" do
    it "sets and gets max stream window" do
      settings = Ngtcp2::Settings.new
      settings.max_stream_window(3_000_000_u64)
      settings.max_stream_window.should eq(3_000_000_u64)
    end

    it "supports builder pattern" do
      settings = Ngtcp2::Settings.new
        .max_stream_window(2_000_000_u64)

      settings.max_stream_window.should eq(2_000_000_u64)
    end
  end

  describe "#handshake_timeout" do
    it "sets and gets handshake timeout" do
      timeout = 10.seconds
      settings = Ngtcp2::Settings.new
      settings.handshake_timeout(timeout)
      settings.handshake_timeout.should eq(timeout)
    end

    it "supports builder pattern" do
      timeout = 30.seconds
      settings = Ngtcp2::Settings.new
        .handshake_timeout(timeout)

      settings.handshake_timeout.should eq(timeout)
    end
  end

  describe "builder pattern chaining" do
    it "supports chaining multiple setters" do
      settings = Ngtcp2::Settings.new
        .congestion_control(Ngtcp2::LibNgtcp2::CCAlgo::BBR)
        .max_tx_udp_payload_size(1400)
        .initial_rtt(25.milliseconds)
        .max_window(10_000_000_u64)
        .max_stream_window(5_000_000_u64)
        .handshake_timeout(30.seconds)

      settings.congestion_control.should eq(Ngtcp2::LibNgtcp2::CCAlgo::BBR)
      settings.max_tx_udp_payload_size.should eq(1400)
      settings.initial_rtt.should eq(25.milliseconds)
      settings.max_window.should eq(10_000_000_u64)
      settings.max_stream_window.should eq(5_000_000_u64)
      settings.handshake_timeout.should eq(30.seconds)
    end
  end

  describe "#to_unsafe" do
    it "returns a valid pointer for FFI calls" do
      settings = Ngtcp2::Settings.new
      ptr = settings.to_unsafe

      ptr.should_not be_nil
      ptr.null?.should be_false
    end

    it "pointer reflects changes made through builder methods" do
      settings = Ngtcp2::Settings.new
        .congestion_control(Ngtcp2::LibNgtcp2::CCAlgo::RENO)

      ptr = settings.to_unsafe
      ptr.value.cc_algo.should eq(Ngtcp2::LibNgtcp2::CCAlgo::RENO)
    end
  end
end
