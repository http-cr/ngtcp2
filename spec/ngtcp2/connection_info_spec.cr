require "../spec_helper"

describe Ngtcp2::ConnectionInfo do
  describe ".new" do
    it "creates ConnectionInfo with zero-initialized values" do
      info = Ngtcp2::ConnectionInfo.new
      info.should_not be_nil
      info.latest_rtt.should eq(Time::Span.zero)
      info.min_rtt.should eq(Time::Span.zero)
      info.smoothed_rtt.should eq(Time::Span.zero)
      info.rttvar.should eq(Time::Span.zero)
      info.cwnd.should eq(0)
      info.ssthresh.should eq(0)
      info.bytes_in_flight.should eq(0)
      info.pkt_sent.should eq(0)
      info.bytes_sent.should eq(0)
      info.pkt_recv.should eq(0)
      info.bytes_recv.should eq(0)
      info.pkt_lost.should eq(0)
      info.bytes_lost.should eq(0)
      info.ping_recv.should eq(0)
      info.pkt_discarded.should eq(0)
    end
  end

  describe "#latest_rtt" do
    it "returns RTT as Time::Span" do
      info = Ngtcp2::ConnectionInfo.new
      info.latest_rtt.should be_a(Time::Span)
    end

    it "converts nanoseconds correctly" do
      info = Ngtcp2::ConnectionInfo.new
      # Manually set the internal value for testing
      info.to_unsafe.value.latest_rtt = 25_000_000_u64 # 25ms in nanoseconds
      info.latest_rtt.should eq(25.milliseconds)
    end
  end

  describe "#min_rtt" do
    it "returns RTT as Time::Span" do
      info = Ngtcp2::ConnectionInfo.new
      info.min_rtt.should be_a(Time::Span)
    end

    it "converts nanoseconds correctly" do
      info = Ngtcp2::ConnectionInfo.new
      info.to_unsafe.value.min_rtt = 10_000_000_u64 # 10ms in nanoseconds
      info.min_rtt.should eq(10.milliseconds)
    end
  end

  describe "#smoothed_rtt" do
    it "returns RTT as Time::Span" do
      info = Ngtcp2::ConnectionInfo.new
      info.smoothed_rtt.should be_a(Time::Span)
    end

    it "converts nanoseconds correctly" do
      info = Ngtcp2::ConnectionInfo.new
      info.to_unsafe.value.smoothed_rtt = 30_000_000_u64 # 30ms in nanoseconds
      info.smoothed_rtt.should eq(30.milliseconds)
    end
  end

  describe "#rttvar" do
    it "returns RTT variance as Time::Span" do
      info = Ngtcp2::ConnectionInfo.new
      info.rttvar.should be_a(Time::Span)
    end

    it "converts nanoseconds correctly" do
      info = Ngtcp2::ConnectionInfo.new
      info.to_unsafe.value.rttvar = 5_000_000_u64 # 5ms in nanoseconds
      info.rttvar.should eq(5.milliseconds)
    end
  end

  describe "#cwnd" do
    it "returns congestion window in bytes" do
      info = Ngtcp2::ConnectionInfo.new
      info.to_unsafe.value.cwnd = 14720_u64
      info.cwnd.should eq(14720)
    end

    it "returns 0 when not set" do
      info = Ngtcp2::ConnectionInfo.new
      info.cwnd.should eq(0)
    end
  end

  describe "#ssthresh" do
    it "returns slow start threshold in bytes" do
      info = Ngtcp2::ConnectionInfo.new
      info.to_unsafe.value.ssthresh = 100000_u64
      info.ssthresh.should eq(100000)
    end

    it "returns 0 when not set" do
      info = Ngtcp2::ConnectionInfo.new
      info.ssthresh.should eq(0)
    end
  end

  describe "#bytes_in_flight" do
    it "returns bytes in flight" do
      info = Ngtcp2::ConnectionInfo.new
      info.to_unsafe.value.bytes_in_flight = 5000_u64
      info.bytes_in_flight.should eq(5000)
    end

    it "returns 0 when no bytes in flight" do
      info = Ngtcp2::ConnectionInfo.new
      info.bytes_in_flight.should eq(0)
    end
  end

  describe "#pkt_sent and #bytes_sent" do
    it "returns packet and byte counts" do
      info = Ngtcp2::ConnectionInfo.new
      info.to_unsafe.value.pkt_sent = 42_u64
      info.to_unsafe.value.bytes_sent = 12000_u64
      info.pkt_sent.should eq(42)
      info.bytes_sent.should eq(12000)
    end
  end

  describe "#bytes_lost" do
    it "returns total bytes lost" do
      info = Ngtcp2::ConnectionInfo.new
      info.to_unsafe.value.bytes_lost = 1500_u64
      info.bytes_lost.should eq(1500)
    end

    it "returns 0 when no bytes lost" do
      info = Ngtcp2::ConnectionInfo.new
      info.bytes_lost.should eq(0)
    end
  end

  describe "#to_unsafe" do
    it "returns a valid pointer for FFI calls" do
      info = Ngtcp2::ConnectionInfo.new
      ptr = info.to_unsafe

      ptr.should_not be_nil
      ptr.null?.should be_false
    end

    it "pointer can be used to populate values" do
      info = Ngtcp2::ConnectionInfo.new
      ptr = info.to_unsafe

      ptr.value.latest_rtt = 25_000_000_u64
      ptr.value.cwnd = 14720_u64
      ptr.value.bytes_in_flight = 5000_u64

      info.latest_rtt.should eq(25.milliseconds)
      info.cwnd.should eq(14720)
      info.bytes_in_flight.should eq(5000)
    end
  end

  describe "#to_s" do
    it "provides a readable string representation" do
      info = Ngtcp2::ConnectionInfo.new
      info.to_unsafe.value.latest_rtt = 25_000_000_u64
      info.to_unsafe.value.min_rtt = 10_000_000_u64
      info.to_unsafe.value.smoothed_rtt = 20_000_000_u64
      info.to_unsafe.value.cwnd = 14720_u64
      info.to_unsafe.value.bytes_in_flight = 5000_u64
      info.to_unsafe.value.bytes_lost = 100_u64

      str = info.to_s
      str.should contain("ConnectionInfo")
      str.should contain("latest_rtt")
      str.should contain("min_rtt")
      str.should contain("smoothed_rtt")
      str.should contain("cwnd")
      str.should contain("bytes_in_flight")
      str.should contain("bytes_lost")
    end
  end
end
