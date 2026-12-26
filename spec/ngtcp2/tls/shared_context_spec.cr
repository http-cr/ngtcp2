require "../../spec_helper"

# Connects with TLS over TCP, or rather over a pipe. Returns the protocols
# negotiated, or what the client raised.
private def connect(client : OpenSSL::SSL::Context::Client, server : OpenSSL::SSL::Context::Server) : {String?, String?} | OpenSSL::SSL::Error
  left, right = UNIXSocket.pair
  done = Channel(String | OpenSSL::SSL::Error | Nil).new(1)
  spawn do
    socket = OpenSSL::SSL::Socket::Server.new(right, server, sync_close: true)
    done.send(socket.alpn_protocol)
    socket.close
  rescue error : OpenSSL::SSL::Error
    done.send(error)
  ensure
    right.close
  end
  socket = OpenSSL::SSL::Socket::Client.new(left, client, sync_close: true, hostname: "server.example")
  protocol = socket.alpn_protocol
  {protocol, done.receive.as(String?)}
rescue error : OpenSSL::SSL::Error
  error
ensure
  left.try &.close
end

private def protocols(pair : Pair) : {String?, String?}
  {pair.client.alpn, pair.server.alpn}
end

describe Ngtcp2::TLS do
  it "leaves the protocols and versions of a shared context alone" do
    {true, false}.each do |before|
      client, server = Fixtures.client_context, Fixtures.server_context
      set = -> do
        client.alpn_protocol = "http/1.1"
        server.alpn_protocol = "http/1.1"
      end
      set.call if before
      client_tls = {"a", "b"}.map { |alpn| Ngtcp2::ClientTLS.new(client, alpn: {alpn}) }
      server_tls = {"a", "b"}.map { |alpn| Ngtcp2::ServerTLS.new(server, alpn: {alpn}) }
      # For example, when an application configures ALPN for TCP after creating ServerTLS.
      set.call unless before

      2.times do |i|
        Pair.open(client_tls: client_tls[i], server_tls: server_tls[i]) do |pair|
          protocol = "ab"[i].to_s
          protocols(pair).should eq({protocol, protocol})
        end
      end
      connect(client, server).should eq({"http/1.1", "http/1.1"})
      old = Fixtures.client_context
      old.add_options(OpenSSL::SSL::Options::NO_TLS_V1_3)
      connect(old, server).should eq({nil, nil})
      # The other protocols are not offered to QUIC clients.
      pair = Pair.new(client_tls: Fixtures.client_tls(alpn: {"http/1.1"}), server_tls: server_tls[0])
      expect_raises(Ngtcp2::CryptoError) { pair.handshake }.alert.should eq 120
      pair.destroy
    end
  end

  it "accepts TCP clients of a server context without protocols" do
    client, server = Fixtures.client_context, Fixtures.server_context
    Ngtcp2::ServerTLS.new(server, alpn: {"a"})
    connect(client, server).should eq({nil, nil})
    client.alpn_protocol = "other"
    connect(client, server).should eq({nil, nil})
  end

  it "does not let the verifier of one user decide for others" do
    context = OpenSSL::SSL::Context::Client.new
    calls = 0
    accepting = Ngtcp2::ClientTLS.new(context, alpn: Fixtures::ALPN, verifier: ->(_certificate : Ngtcp2::Certificate) { calls += 1; true })
    verifying = Ngtcp2::ClientTLS.new(context, alpn: Fixtures::ALPN)
    Pair.open(client_tls: accepting) { }
    calls.should eq 1
    # It does not trust the authority of the specs.
    pair = Pair.new(client_tls: verifying)
    expect_raises(Ngtcp2::CertificateError) { pair.handshake }.alert.should eq 48
    pair.destroy
    connect(context, Fixtures.server_context).should be_a(OpenSSL::SSL::Error)
    calls.should eq 1

    context.ca_certificates = "#{Fixtures::DIRECTORY}/ca.crt"
    Pair.open(client_tls: verifying) { }
    connect(context, Fixtures.server_context).should eq({nil, nil})
    calls.should eq 1
  end

  it "asks the verifier even if the context verifies nothing" do
    context = OpenSSL::SSL::Context::Client.insecure
    tls = Ngtcp2::ClientTLS.new(context, alpn: Fixtures::ALPN, verifier: ->(_certificate : Ngtcp2::Certificate) { false })
    context.verify_mode.none?.should be_true
    pair = Pair.new(client_tls: tls)
    expect_raises(Ngtcp2::CertificateError) { pair.handshake }
    pair.destroy
  end
end
