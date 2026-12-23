require "../spec_helper"

describe Ngtcp2::PacketInfo do
  describe ".new" do
    it "creates PacketInfo with default ECN" do
      pkt_info = Ngtcp2::PacketInfo.new
      pkt_info.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::NotEct)
    end

    it "creates PacketInfo with specified ECN" do
      pkt_info = Ngtcp2::PacketInfo.new(Ngtcp2::LibNgtcp2::Ecn::Ect0)
      pkt_info.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::Ect0)
    end

    it "creates PacketInfo with ECN ECT1" do
      pkt_info = Ngtcp2::PacketInfo.new(Ngtcp2::LibNgtcp2::Ecn::Ect1)
      pkt_info.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::Ect1)
    end

    it "creates PacketInfo with ECN CE (Congestion Experienced)" do
      pkt_info = Ngtcp2::PacketInfo.new(Ngtcp2::LibNgtcp2::Ecn::Ce)
      pkt_info.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::Ce)
    end
  end

  describe "#ecn" do
    it "returns the ECN value" do
      pkt_info = Ngtcp2::PacketInfo.new(Ngtcp2::LibNgtcp2::Ecn::Ect0)
      pkt_info.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::Ect0)
    end

    it "returns NotEct by default" do
      pkt_info = Ngtcp2::PacketInfo.new
      pkt_info.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::NotEct)
    end
  end

  describe "#ecn=" do
    it "sets the ECN value" do
      pkt_info = Ngtcp2::PacketInfo.new
      pkt_info.ecn = Ngtcp2::LibNgtcp2::Ecn::Ect1
      pkt_info.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::Ect1)
    end

    it "can be changed multiple times" do
      pkt_info = Ngtcp2::PacketInfo.new
      pkt_info.ecn = Ngtcp2::LibNgtcp2::Ecn::Ect0
      pkt_info.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::Ect0)
      pkt_info.ecn = Ngtcp2::LibNgtcp2::Ecn::Ce
      pkt_info.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::Ce)
    end
  end

  describe "#ecn_enabled?" do
    it "returns false when ECN is NotEct" do
      pkt_info = Ngtcp2::PacketInfo.new(Ngtcp2::LibNgtcp2::Ecn::NotEct)
      pkt_info.ecn_enabled?.should be_false
    end

    it "returns true when ECN is Ect0" do
      pkt_info = Ngtcp2::PacketInfo.new(Ngtcp2::LibNgtcp2::Ecn::Ect0)
      pkt_info.ecn_enabled?.should be_true
    end

    it "returns true when ECN is Ect1" do
      pkt_info = Ngtcp2::PacketInfo.new(Ngtcp2::LibNgtcp2::Ecn::Ect1)
      pkt_info.ecn_enabled?.should be_true
    end

    it "returns true when ECN is Ce" do
      pkt_info = Ngtcp2::PacketInfo.new(Ngtcp2::LibNgtcp2::Ecn::Ce)
      pkt_info.ecn_enabled?.should be_true
    end

    it "updates after setting ECN" do
      pkt_info = Ngtcp2::PacketInfo.new
      pkt_info.ecn_enabled?.should be_false
      pkt_info.ecn = Ngtcp2::LibNgtcp2::Ecn::Ect0
      pkt_info.ecn_enabled?.should be_true
    end
  end

  describe "#to_unsafe" do
    it "returns a valid pointer for FFI calls" do
      pkt_info = Ngtcp2::PacketInfo.new(Ngtcp2::LibNgtcp2::Ecn::Ect0)
      ptr = pkt_info.to_unsafe

      ptr.should_not be_nil
      ptr.null?.should be_false
      ptr.value.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::Ect0.value)
    end

    it "pointer reflects ECN changes" do
      pkt_info = Ngtcp2::PacketInfo.new
      pkt_info.ecn = Ngtcp2::LibNgtcp2::Ecn::Ce

      ptr = pkt_info.to_unsafe
      ptr.value.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::Ce.value)
    end

    it "reflects mutations written through pointer" do
      pkt_info = Ngtcp2::PacketInfo.new
      ptr = pkt_info.to_unsafe
      ptr.value.ecn = Ngtcp2::LibNgtcp2::Ecn::Ect1.value

      pkt_info.ecn.should eq(Ngtcp2::LibNgtcp2::Ecn::Ect1)
    end
  end
end
