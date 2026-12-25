require "../spec_helper"

describe Ngtcp2::Runtime do
  it "accepts the libraries in use" do
    Ngtcp2::Runtime.check
    Ngtcp2::Runtime.single_openssl?.should be_true
  end

  it "uses the libraries that the build script chose" do
    config = File.read(CHeaders::ROOT / "ext" / "build-config")
    bundled = File.realpath(CHeaders::ROOT / "ext")
    {
      "NGTCP2"  => {(->Ngtcp2::LibNgtcp2.conn_del).pointer, (->Ngtcp2::LibNgtcp2Crypto.ossl_init).pointer},
      "OPENSSL" => {(->LibSSL.tls_method).pointer, (->LibCrypto.evp_sha256).pointer},
    }.each do |name, functions|
      functions.each do |function|
        LibC.dladdr(function, out info).should_not eq 0
        path = File.realpath(String.new(info.dli_fname))
        path.starts_with?(bundled).should eq(config.includes?("#{name}=bundled"))
      end
    end
  end

  it "rejects old versions of OpenSSL" do
    expect_raises(Ngtcp2::IncompatibleLibraryError, "OpenSSL 3.5.0 or later is required, found 3.0.13") do
      Ngtcp2::Runtime.check_openssl_version(0x300000d0_u64)
    end
    Ngtcp2::Runtime.check_openssl_version(0x30500000_u64)
  end

  it "rejects two copies of OpenSSL" do
    Ngtcp2::Runtime.same_method?(LibSSL.tls_method.as(Void*)).should be_true
    Ngtcp2::Runtime.same_method?(Pointer(Void).new(16_u64)).should be_false
  end
end
