require "spec"
require "../spec_helper"

describe "Ngtcp2::LibNgtcp2" do
  it "exposes version information" do
    info_ptr = Ngtcp2::LibNgtcp2.ngtcp2_version(0)
    info_ptr.null?.should be_false, "ngtcp2_version returned null"

    info = info_ptr.value
    version = String.new(info.version_str)
    version.should match(/\A\d+\.\d+\.\d+\z/)
    info.version_num.should be > 0
    info.age.should be >= 0
  end

  it "initializes cids using ngtcp2" do
    cid = Ngtcp2::LibNgtcp2::CID.new
    payload = Bytes[0xAA_u8, 0xBB_u8, 0xCC_u8]
    length = LibC::SizeT.new(payload.size)

    Ngtcp2::LibNgtcp2.ngtcp2_cid_init(pointerof(cid), payload.to_unsafe, length)

    cid.datalen.should eq length
    cid.data[0].should eq 0xAA
    cid.data[1].should eq 0xBB
    cid.data[2].should eq 0xCC
  end

  it "defines RFC 8446 TLS alert codes" do
    Ngtcp2::TLSAlert::UNEXPECTED_MESSAGE.should eq(10_u8)
    Ngtcp2::TLSAlert::HANDSHAKE_FAILURE.should eq(40_u8)
    Ngtcp2::TLSAlert::MISSING_EXTENSION.should eq(109_u8)
    Ngtcp2::TLSAlert::UNSUPPORTED_EXTENSION.should eq(110_u8)
    Ngtcp2::TLSAlert::NO_APPLICATION_PROTOCOL.should eq(120_u8)
  end
end
