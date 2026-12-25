require "../../spec_helper"

private PEER    = OpenSSL::SSL::VerifyMode::PEER
private REQUIRE = PEER | OpenSSL::SSL::VerifyMode::FAIL_IF_NO_PEER_CERT

# A server context that requires certificates issued by *authority*.
private def strict_context(name = "server", authority = "ca", mode = REQUIRE) : OpenSSL::SSL::Context::Server
  context = Fixtures.server_context(name)
  context.ca_certificates = "#{Fixtures::DIRECTORY}/#{authority}.crt"
  context.verify_mode = mode
  context
end

private def client_with_certificate : Ngtcp2::ClientTLS
  context = Fixtures.client_context
  context.certificate_chain = "#{Fixtures::DIRECTORY}/client.crt"
  context.private_key = "#{Fixtures::DIRECTORY}/client.key"
  Ngtcp2::ClientTLS.new(context, alpn: Fixtures::ALPN)
end

private def reject(alert, server_tls, client_tls = Fixtures.client_tls, ticket = nil, server_name = "server.example")
  pair = Pair.new(server_tls: server_tls, client_tls: client_tls, ticket: ticket, server_name: server_name)
  expect_raises(Ngtcp2::CertificateError) { pair.handshake }.alert.should eq alert
  pair.destroy
end

private def server(main, hosts, early_data = false)
  Ngtcp2::ServerTLS.new(main, alpn: Fixtures::ALPN, hosts: hosts, early_data: early_data)
end

private def hook(main, host) : Ngtcp2::ServerTLS
  Ngtcp2::ServerTLS.new(host, alpn: Fixtures::ALPN)
  main.on_server_name { |name| host if name == "server.example" }
  Ngtcp2::ServerTLS.new(main, alpn: Fixtures::ALPN)
end

describe Ngtcp2::ServerTLS do
  describe "hosts" do
    it "have their own certificates, by name and by wildcard" do
      tls = server(Fixtures.server_context("client"), {"Server.Example." => Fixtures.server_context, "*.WILD.example" => Fixtures.server_context, "bÜcher.example" => Fixtures.server_context})
      {"server.example", "a.wild.example", "bücher.example"}.each do |name|
        Pair.open(server_tls: tls, server_name: name) do |pair|
          pair.client.peer_certificate.should_not(be_nil).der.should eq Fixtures.der("server")
        end
      end
      Pair.open(server_tls: tls, server_name: "client.example") do |pair|
        pair.client.peer_certificate.should_not(be_nil).der.should eq Fixtures.der("client")
      end
      # A wildcard is for one label, and not for none.
      {"a.b.wild.example", "wild.example"}.each { |name| Ngtcp2::ServerTLS.normalize_host(name) }
      {"a.b.wild.example", "wild.example"}.each do |name|
        insecure = Fixtures.client_context
        insecure.verify_mode = OpenSSL::SSL::VerifyMode::NONE
        Pair.open(server_tls: tls, server_name: name, client_tls: Ngtcp2::ClientTLS.new(insecure, alpn: Fixtures::ALPN)) do |pair|
          pair.client.peer_certificate.should_not(be_nil).der.should eq Fixtures.der("client")
        end
      end
    end

    it "need a proper name" do
      {"", "*.", "a b", "*", "a.*.b", "*.*.b"}.each do |name|
        expect_raises(ArgumentError, "Invalid host name") { server(Fixtures.server_context, {name => Fixtures.server_context}) }
      end
    end

    {% for how in %w(server hook) %}
      it "verify clients even if the main context does not ({{ how.id }})" do
        tls = {{ how.id }}(Fixtures.server_context, {{ how == "hook" ? "strict_context".id : %({"server.example" => strict_context}).id }})
        reject 116, tls
        Pair.open(server_tls: tls, client_tls: client_with_certificate) do |pair|
          pair.server.peer_certificate.should_not(be_nil).der.should eq Fixtures.der("client")
        end
        # Other names are not affected.
        Pair.open(server_tls: tls, server_name: "a.wild.example", &.server.peer_certificate.should(be_nil))
      end

      it "do not verify clients even if the main context does ({{ how.id }})" do
        tls = {{ how.id }}(strict_context, {{ how == "hook" ? "Fixtures.server_context".id : %({"server.example" => Fixtures.server_context}).id }})
        Pair.open(server_tls: tls, client_tls: client_with_certificate, &.server.peer_certificate.should(be_nil))
        reject 116, tls, server_name: "a.wild.example"
      end

      it "verify clients with their own authorities ({{ how.id }})" do
        main, other = strict_context, strict_context(authority: "server")
        tls = {{ how.id }}(main, {{ how == "hook" ? "other".id : %({"server.example" => other}).id }})
        reject 48, tls, client_with_certificate
        Pair.open(server_tls: tls, client_tls: client_with_certificate, server_name: "a.wild.example") { }

        tls = {{ how.id }}(strict_context(authority: "server"), {{ how == "hook" ? "strict_context".id : %({"server.example" => strict_context}).id }})
        Pair.open(server_tls: tls, client_tls: client_with_certificate) { }
        reject 48, tls, client_with_certificate, server_name: "a.wild.example"
      end

      # OpenSSL does not verify again when resuming.
      it "do not accept sessions of other hosts ({{ how.id }})" do
        tls = {{ how.id }}(Fixtures.server_context, {{ how == "hook" ? "strict_context".id : %({"server.example" => strict_context}).id }})
        tickets = [] of Ngtcp2::SessionTicket
        callbacks = Ngtcp2::Callbacks.new.on_session_ticket { |_, ticket| tickets << ticket }
        Pair.open(callbacks, server_tls: tls, server_name: "a.wild.example") { }
        lax = tickets.last
        # An attacker says that it is for the other host.
        moved = Ngtcp2::SessionTicket.new("server.example", lax.alpn, lax.version, true, false, lax.transport_params, lax.session, lax.trust)
        reject 116, tls, ticket: moved
        Pair.open(server_tls: tls, server_name: "a.wild.example", ticket: lax, &.server.session_resumed?.should(be_true))

        tickets.clear
        Pair.open(callbacks, server_tls: tls, client_tls: client_with_certificate) { }
        Pair.open(server_tls: tls, client_tls: client_with_certificate, ticket: tickets.last) do |pair|
          pair.server.session_resumed?.should be_true
          pair.server.peer_certificate.should_not(be_nil).der.should eq Fixtures.der("client")
        end
      end
    {% end %}

    it "do not accept sessions of another server with the same context" do
      main = Fixtures.server_context
      tickets = [] of Ngtcp2::SessionTicket
      callbacks = Ngtcp2::Callbacks.new.on_session_ticket { |_, ticket| tickets << ticket }
      Pair.open(callbacks, server_tls: server(main, {"server.example" => Fixtures.server_context})) { }
      Pair.open(callbacks, server_tls: server(main, nil)) { }
      tls = server(main, {"server.example" => strict_context})
      tickets.size.should eq 4
      tickets.each { |ticket| reject 116, tls, ticket: ticket }
    end

    it "accept early data" do
      tls = server(Fixtures.server_context, {"server.example" => Fixtures.server_context}, early_data: true)
      tickets = [] of Ngtcp2::SessionTicket
      callbacks = Ngtcp2::Callbacks.new.on_session_ticket { |_, ticket| tickets << ticket }
      Pair.open(callbacks, server_tls: tls) { }
      Pair.open(server_tls: tls, ticket: tickets.last, early_data: true) do |pair|
        pair.client.early_data_status.accepted?.should be_true
      end
    end
  end

  describe ".requested_name" do
    it "reads the extension, and ignores malformed ones" do
      extension = Bytes[0, 7, 0, 0, 4, 'A'.ord, '.'.ord, 'b'.ord, '.'.ord]
      Ngtcp2::ServerTLS.requested_name(extension).should eq "a.b"
      (0...extension.size).each { |size| Ngtcp2::ServerTLS.requested_name(extension[0, size]).should be_nil }
      extension[2] = 1
      Ngtcp2::ServerTLS.requested_name(extension).should be_nil
    end
  end
end
