require "../../spec_helper"

describe Ngtcp2::ServerTLS do
  it "knows the name the client asked for" do
    Pair.open { |pair| {pair.client.server_name, pair.server.server_name}.should eq({"server.example", "server.example"}) }
    # IP addresses are not sent.
    Pair.open(server_name: "127.0.0.1") { |pair| {pair.client.server_name, pair.server.server_name}.should eq({"127.0.0.1", nil}) }
  end

  it "turns away clients without a common protocol" do
    completed = false
    server = Ngtcp2::Callbacks.new.on_handshake_completed { completed = true }
    pair = Pair.new(server_callbacks: server, client_tls: Fixtures.client_tls(alpn: {"other"}))
    error = expect_raises(Ngtcp2::CryptoError, "no application protocol") { pair.handshake }
    error.alert.should eq 120
    # Before the server sent anything.
    pair.server.stats.packets_sent.should eq 0
    size = pair.server.write_close(pair.buffer, Ngtcp2::CloseInfo.for(error).should_not(be_nil), pair.now)
    expect_raises(Ngtcp2::DrainingError) do
      pair.deliver(false, Pair::Datagram.new(pair.buffer[0, size].dup, pair.server.send_path, :not_ect))
    end
    pair.client.remote_close.should_not(be_nil).tls_alert.should eq 120
    completed.should be_false
    pair.destroy
  end

  it "turns away clients that offer no protocols" do
    tls = Fixtures.client_tls
    LibSSL.ssl_ctx_set_alpn_protos(tls.context, Pointer(UInt8).null, 0).should eq 0
    pair = Pair.new(client_tls: tls)
    expect_raises(Ngtcp2::CryptoError) { pair.handshake }.alert.should eq 120
    # Before the server sent anything.
    pair.server.stats.packets_sent.should eq 0
    pair.destroy
  end

  it "requires protocols" do
    expect_raises(ArgumentError, "requires an application protocol") { Fixtures.server_tls(alpn: [] of String) }
  end

  describe "#select_alpn" do
    tls = Fixtures.server_tls(alpn: {"h3", "x"})

    it "ignores malformed lists" do
      tls.select_alpn(Bytes.empty).should be_nil
      tls.select_alpn(Bytes[5, 'h'.ord, '3'.ord]).should be_nil
      tls.select_alpn(Bytes[0, 0, 0]).should be_nil
      tls.select_alpn(Bytes[1, 'x'.ord, 200]).should eq({1, 1_u8})
      tls.select_alpn("\u{1}x\u{2}h3".to_slice).should eq({3, 2_u8})
    end
  end

  describe "client certificates" do
    server_tls = -> do
      context = Fixtures.server_context
      context.ca_certificates = "#{Fixtures::DIRECTORY}/ca.crt"
      context.verify_mode = OpenSSL::SSL::VerifyMode::PEER | OpenSSL::SSL::VerifyMode::FAIL_IF_NO_PEER_CERT
      Ngtcp2::ServerTLS.new(context, alpn: Fixtures::ALPN)
    end

    client_tls = -> do
      context = Fixtures.client_context
      context.certificate_chain = "#{Fixtures::DIRECTORY}/client.crt"
      context.private_key = "#{Fixtures::DIRECTORY}/client.key"
      Ngtcp2::ClientTLS.new(context, alpn: Fixtures::ALPN)
    end

    # Session tickets contain the certificate of the client, which makes them
    # span packets. OpenSSL then wants more, unless it finds an old error.
    it "do not mind errors that others left behind in OpenSSL's queue" do
      poison = -> do
        garbage = Bytes[1, 2, 3]
        pointer = garbage.to_unsafe
        Ngtcp2::LibOpenSSLExt.d2i_session(nil, pointerof(pointer), garbage.size).null?.should be_true
        Ngtcp2::LibOpenSSLExt.err_peek_last_error.should_not eq 0
      end
      tickets = 0
      callbacks = Ngtcp2::Callbacks.new.on_session_ticket { tickets += 1 }
      pair = Pair.new(callbacks, client_tls: client_tls.call, server_tls: server_tls.call)
      pair.drop = ->(_from_client : Bool, _data : Bytes) { poison.call; false }
      poison.call
      pair.handshake
      tickets.should eq 2
      pair.destroy
      Ngtcp2::LibOpenSSLExt.err_clear_error
    end

    it "are verified and available" do
      Pair.open(client_tls: client_tls.call, server_tls: server_tls.call) do |pair|
        pair.server.peer_certificate.should_not(be_nil).der.should eq Fixtures.der("client")
      end
      Pair.open(&.server.peer_certificate.should(be_nil))
    end

    it "can be required" do
      pair = Pair.new(server_tls: server_tls.call)
      error = expect_raises(Ngtcp2::CertificateError) { pair.handshake }
      error.alert.should eq 116 # certificate_required
      pair.destroy
    end
  end

  it "chooses the certificate by server name" do
    main = Fixtures.server_context("client")
    other = Fixtures.server_tls
    main.on_server_name { |name| other.context.as(OpenSSL::SSL::Context::Server) if name == "server.example" }
    Pair.open(server_tls: Ngtcp2::ServerTLS.new(main, alpn: Fixtures::ALPN)) do |pair|
      pair.client.peer_certificate.should_not(be_nil).der.should eq Fixtures.der("server")
    end
  end
end
