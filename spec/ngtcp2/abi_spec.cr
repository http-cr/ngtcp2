require "../spec_helper"

describe "Ngtcp2 C ABI validation against installed libngtcp2 headers" do
  it "matches C sizeof for all core ngtcp2 structs" do
    cflags = `pkg-config --cflags libngtcp2 2>/dev/null`.strip
    next if cflags.empty?

    c_src = <<-'C'
      #include <stdio.h>
      #include <ngtcp2/ngtcp2.h>
      #include <ngtcp2/ngtcp2_crypto.h>
      int main(void) {
        printf("%zu %zu %zu %zu %zu %zu %zu %zu %zu\n",
          sizeof(ngtcp2_conn_info),
          sizeof(ngtcp2_settings),
          sizeof(ngtcp2_transport_params),
          sizeof(ngtcp2_path_storage),
          sizeof(ngtcp2_cid),
          sizeof(ngtcp2_pkt_info),
          sizeof(ngtcp2_ccerr),
          sizeof(ngtcp2_version_cid),
          sizeof(ngtcp2_crypto_conn_ref));
        return 0;
      }
      C

    tmp_c = File.tempname("ngtcp2_abi", ".c")
    tmp_bin = File.tempname("ngtcp2_abi", "")
    begin
      File.write(tmp_c, c_src)
      status = Process.run("cc", cflags.split + [tmp_c, "-o", tmp_bin])
      status.success?.should be_true
      output = `#{tmp_bin}`.strip.split.map(&.to_i)
      output[0].should eq(sizeof(Ngtcp2::LibNgtcp2::ConnInfo))
      output[1].should eq(sizeof(Ngtcp2::LibNgtcp2::Settings))
      output[2].should eq(sizeof(Ngtcp2::LibNgtcp2::TransportParams))
      output[3].should eq(sizeof(Ngtcp2::LibNgtcp2::PathStorage))
      output[4].should eq(sizeof(Ngtcp2::LibNgtcp2::CID))
      output[5].should eq(sizeof(Ngtcp2::LibNgtcp2::PktInfo))
      output[6].should eq(sizeof(Ngtcp2::LibNgtcp2::CcErr))
      output[7].should eq(sizeof(Ngtcp2::LibNgtcp2::VersionCID))
      output[8].should eq(sizeof(Ngtcp2::LibCryptoOssl::CryptoConnRef))
    ensure
      File.delete?(tmp_c)
      File.delete?(tmp_bin)
    end
  end
end
