require "../../spec_helper"

# Fails a handshake, and returns the error and the reason the server is given.
private def fail_handshake(pair : Pair) : {Ngtcp2::CryptoError, Ngtcp2::CloseInfo}
  error = expect_raises(Ngtcp2::CryptoError) { pair.handshake }
  size = pair.client.write_close(pair.buffer, Ngtcp2::CloseInfo.for(error).should_not(be_nil), pair.now)
  expect_raises(Ngtcp2::DrainingError) do
    pair.deliver(true, Pair::Datagram.new(pair.buffer[0, size].dup, pair.client.send_path, :not_ect))
  end
  close = pair.server.remote_close.should_not(be_nil)
  pair.destroy
  {error, close}
end

private class ServerWithoutALPN < Ngtcp2::ServerTLS
  def configure(ssl, params, version) : Bytes
    super.tap do
      # Ignores the extension.
      LibSSL.ssl_ctx_set_alpn_select_cb(context, ->(_ssl : LibSSL::SSL, _out : UInt8**, _outlen : UInt8*, _in : UInt8*, _inlen : LibC::Int, _arg : Void*) { 3 }, nil)
    end
  end
end

private def insecure_context : OpenSSL::SSL::Context::Client
  context = OpenSSL::SSL::Context::Client.new
  context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
  context
end

private def sni(connection : Ngtcp2::Connection) : String?
  name = LibSSL.ssl_get_servername(connection.@native.ssl, LibSSL::TLSExt::NAMETYPE_host_name)
  String.new(name) unless name.null?
end

describe Ngtcp2::ClientTLS do
  describe "server name verification" do
    {
      "server.example"       => "server.example",
      "SERVER.Example."      => "server.example",
      "a.wild.example"       => "a.wild.example",
      "bücher.example"       => "xn--bcher-kva.example",
      "BÜCHER.Example"       => "xn--bcher-kva.example",
      "bu\u0308cher.example" => "xn--bcher-kva.example",
      "127.0.0.1"            => nil,
      "::1"                  => nil,
    }.each do |name, sent|
      it "accepts #{name}" do
        Pair.open(server_name: name) do |pair|
          sni(pair.server).should eq sent
        end
      end
    end

    # RFC 9525 section 6.3 has no use for wildcards that are only part of a label.
    {"bank.example", "a.b.wild.example", "wild.example", "www1.partial.example", "127.0.0.2", "::2"}.each do |name|
      it "rejects a certificate that is not for #{name}" do
        error, close = fail_handshake(Pair.new(server_name: name))
        error.should be_a(Ngtcp2::CertificateError)
        error.message.should_not(be_nil).should match(/mismatch/i)
        close.tls_alert.should eq error.alert
        close.transport_error.should eq Ngtcp2::TransportErrorCode::CryptoError
      end
    end

    it "rejects a certificate of an unknown authority" do
      tls = Ngtcp2::ClientTLS.new(alpn: Fixtures::ALPN)
      error, _ = fail_handshake(Pair.new(client_tls: tls))
      error.should be_a(Ngtcp2::CertificateError)
      error.alert.should eq 48 # unknown_ca
    end

    it "requires a name" do
      expect_raises(ArgumentError, "requires a server name") { Pair.new(server_name: nil) }
    end

    it "ignores the zone of link-local addresses" do
      tls = Fixtures.client_tls
      tls.normalize("fe80::1%1").should eq "fe80::1"
      tls.normalize("fe80::1").should eq "fe80::1"
      # Used to fail with "Invalid server address".
      Pair.new(server_name: "fe80::1%1").destroy
      error, _ = fail_handshake(Pair.new(server_name: "fe80::1%1"))
      error.message.should_not(be_nil).should match(/mismatch/i)
    end

    it "rejects malformed names" do
      {"", ".", "a b", "a\0b", "[::1]", "a:443", "a" * 254}.each do |name|
        expect_raises(ArgumentError, "Invalid server name") { Pair.new(server_name: name) }
      end
    end

    it "can be turned off" do
      Pair.open(client_tls: Ngtcp2::ClientTLS.new(insecure_context, alpn: Fixtures::ALPN), server_name: nil) do |pair|
        sni(pair.server).should be_nil
        pair.client.server_name.should be_nil
      end
      Pair.open(client_tls: Ngtcp2::ClientTLS.new(insecure_context, alpn: Fixtures::ALPN), server_name: "bank.example") do |pair|
        sni(pair.server).should eq "bank.example"
      end
    end
  end

  describe "verifier" do
    it "alone decides which certificate is accepted" do
      seen = [] of Ngtcp2::Certificate
      tls = Ngtcp2::ClientTLS.new(alpn: Fixtures::ALPN, verifier: ->(certificate : Ngtcp2::Certificate) {
        seen << certificate
        certificate.fingerprint == Digest::SHA256.digest(Fixtures.der("server"))
      })
      Pair.open(client_tls: tls, server_name: nil) { }
      Pair.open(client_tls: tls, server_name: "bank.example") { }
      seen.map(&.der).should eq [Fixtures.der("server")] * 2
    end

    it "can reject a certificate that is otherwise valid" do
      error, close = fail_handshake(Pair.new(client_tls: Fixtures.client_tls(verifier: ->(_certificate : Ngtcp2::Certificate) { false })))
      error.should be_a(Ngtcp2::CertificateError)
      close.tls_alert.should eq error.alert
    end

    it "can raise" do
      tls = Fixtures.client_tls(verifier: ->(certificate : Ngtcp2::Certificate) { raise "no" if certificate; true })
      pair = Pair.new(client_tls: tls)
      expect_raises(Ngtcp2::CallbackError, "no") { pair.handshake }
      pair.destroy
    end
  end

  describe "ALPN" do
    it "is required" do
      expect_raises(ArgumentError, "requires an application protocol") { Ngtcp2::ClientTLS.new(alpn: [] of String) }
      expect_raises(ArgumentError, "Invalid application protocol") { Ngtcp2::ClientTLS.new(alpn: {""}) }
      expect_raises(ArgumentError, "Invalid application protocol") { Ngtcp2::ClientTLS.new(alpn: {"a" * 256}) }
    end

    it "is negotiated by the preference of the server" do
      Pair.open(client_tls: Fixtures.client_tls(alpn: {"a", "h3", "b"}), server_tls: Fixtures.server_tls(alpn: {"x", "b", "a"})) do |pair|
        pair.client.alpn.should eq "b"
        pair.server.alpn.should eq "b"
      end
    end

    it "must have been negotiated by the server" do
      error, close = fail_handshake(Pair.new(server_tls: ServerWithoutALPN.new(Fixtures.server_context, alpn: Fixtures::ALPN)))
      error.alert.should eq 120
      close.tls_alert.should eq 120
    end
  end

  it "is not disturbed by errors other users of OpenSSL left behind" do
    pair = Pair.new
    leave_error = -> { OpenSSL::SSL::Context::Client.new.ca_certificates = "/nonexistent" rescue nil }
    20.times do
      LibSSL.ssl_ctx_use_privatekey_file(Fixtures.client_context, "/nonexistent", LibSSL::SSLFileType::PEM)
      Ngtcp2::LibOpenSSLExt.err_peek_error.should_not eq 0
      leave_error.call
      break if pair.exchange == 0
    end
    pair.handshake
    pair.destroy
  end
end
