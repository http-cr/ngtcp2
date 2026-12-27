require "../../spec_helper"

private PEER    = OpenSSL::SSL::VerifyMode::PEER
private REQUIRE = PEER | OpenSSL::SSL::VerifyMode::FAIL_IF_NO_PEER_CERT

private lib SpecOpenSSL
  fun x509_verify_param_set_depth = X509_VERIFY_PARAM_set_depth(param : LibCrypto::X509VerifyParam, depth : LibC::Int)
  fun x509_verify_param_set_purpose = X509_VERIFY_PARAM_set_purpose(param : LibCrypto::X509VerifyParam, purpose : LibC::Int) : LibC::Int
  fun x509_store_set_verify_cb = X509_STORE_set_verify_cb(ctx : LibCrypto::X509_STORE, verify_cb : Ngtcp2::LibOpenSSLExt::VerifyCallback)
  fun d2i_x509_crl = d2i_X509_CRL(a : Ngtcp2::LibOpenSSLExt::X509CRL**, in : UInt8**, len : LibC::Long) : Ngtcp2::LibOpenSSLExt::X509CRL*
  fun x509_crl_free = X509_CRL_free(crl : Ngtcp2::LibOpenSSLExt::X509CRL*)
  fun x509_store_add_crl = X509_STORE_add_crl(xs : LibCrypto::X509_STORE, x : Ngtcp2::LibOpenSSLExt::X509CRL*) : LibC::Int
  fun x509_store_new = X509_STORE_new : LibCrypto::X509_STORE
  fun x509_store_free = X509_STORE_free(v : LibCrypto::X509_STORE)
  fun x509_store_load_locations = X509_STORE_load_locations(ctx : LibCrypto::X509_STORE, file : LibC::Char*, dir : LibC::Char*) : LibC::Int
end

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

    it "does not bypass mTLS when the client switches SNI after a HelloRetryRequest" do
      # Force a HelloRetryRequest: client prefers P-384 (sending its key share),
      # while server only accepts X25519.
      set_groups_list = 92 # SSL_CTRL_SET_GROUPS_LIST
      main = strict_context
      lax = Fixtures.server_context
      client_ctx = Fixtures.client_context
      LibSSL.ssl_ctx_ctrl(main, set_groups_list, 0, "X25519".to_unsafe.as(Void*)).should eq 1
      LibSSL.ssl_ctx_ctrl(lax, set_groups_list, 0, "X25519".to_unsafe.as(Void*)).should eq 1
      LibSSL.ssl_ctx_ctrl(client_ctx, set_groups_list, 0, "P-384:X25519".to_unsafe.as(Void*)).should eq 1

      tls = server(main, {"a.wild.example" => lax})
      client_tls = Ngtcp2::ClientTLS.new(client_ctx, alpn: Fixtures::ALPN)
      pair = Pair.new(client_tls: client_tls, server_tls: tls, server_name: "a.wild.example")
      # First ClientHello goes to the lax host; switch SNI before the client
      # reads the server's HelloRetryRequest and generates ClientHello #2.
      pair.transmit(from_client: true)
      LibSSL.ssl_ctrl(pair.client.@native.ssl, Ngtcp2::LibOpenSSLExt::CTRL_SET_TLSEXT_HOSTNAME, 0, "server.example".to_unsafe.as(Void*)).should eq 1
      expect_raises(Ngtcp2::CertificateError) { pair.handshake }.alert.should eq 116
      pair.destroy

      # Same attack when host selection uses `on_server_name`.
      hook_main = strict_context
      hook_lax = Fixtures.server_context
      LibSSL.ssl_ctx_ctrl(hook_main, set_groups_list, 0, "X25519".to_unsafe.as(Void*)).should eq 1
      LibSSL.ssl_ctx_ctrl(hook_lax, set_groups_list, 0, "X25519".to_unsafe.as(Void*)).should eq 1
      Ngtcp2::ServerTLS.new(hook_lax, alpn: Fixtures::ALPN)
      hook_main.on_server_name { |name| hook_lax if name == "a.wild.example" }
      hook_tls = Ngtcp2::ServerTLS.new(hook_main, alpn: Fixtures::ALPN)
      hook_pair = Pair.new(client_tls: client_tls, server_tls: hook_tls, server_name: "a.wild.example")
      hook_pair.transmit(from_client: true)
      LibSSL.ssl_ctrl(hook_pair.client.@native.ssl, Ngtcp2::LibOpenSSLExt::CTRL_SET_TLSEXT_HOSTNAME, 0, "server.example".to_unsafe.as(Void*)).should eq 1
      expect_raises(Ngtcp2::CertificateError) { hook_pair.handshake }.alert.should eq 116
      hook_pair.destroy
    end

    it "rejects HRR SNI switches between two REQUIRE contexts with different CAs" do
      set_groups_list = 92 # SSL_CTRL_SET_GROUPS_LIST
      main = strict_context(authority: "server")
      host = strict_context(authority: "ca")
      host.alpn_protocol = Fixtures::ALPN.first
      client_ctx = Fixtures.client_context
      client_ctx.certificate_chain = "#{Fixtures::DIRECTORY}/client.crt"
      client_ctx.private_key = "#{Fixtures::DIRECTORY}/client.key"
      LibSSL.ssl_ctx_ctrl(main, set_groups_list, 0, "X25519".to_unsafe.as(Void*)).should eq 1
      LibSSL.ssl_ctx_ctrl(host, set_groups_list, 0, "X25519".to_unsafe.as(Void*)).should eq 1
      LibSSL.ssl_ctx_ctrl(client_ctx, set_groups_list, 0, "P-384:X25519".to_unsafe.as(Void*)).should eq 1

      main.on_server_name { |name| host if name == "a.wild.example" }
      tls = Ngtcp2::ServerTLS.new(main, alpn: Fixtures::ALPN)
      client_tls = Ngtcp2::ClientTLS.new(client_ctx, alpn: Fixtures::ALPN)
      pair = Pair.new(client_tls: client_tls, server_tls: tls, server_name: "a.wild.example")
      pair.transmit(from_client: true)
      LibSSL.ssl_ctrl(pair.client.@native.ssl, Ngtcp2::LibOpenSSLExt::CTRL_SET_TLSEXT_HOSTNAME, 0, "server.example".to_unsafe.as(Void*)).should eq 1
      # Now that the hook context is resolved in choose_host, OpenSSL enforces
      # main's CA on ClientHello #2 (alert 48) or verify_server_handshake catches
      # the SNI change (alert 47).
      expect_raises(Ngtcp2::CryptoError) { pair.handshake }.alert.in?({47_u8, 48_u8}).should be_true
      pair.destroy
    end

    it "invalidates old tickets and 0-RTT when an on_server_name hook tightens policy or rotates CAs" do
      ca_a = strict_context(authority: "ca")
      ca_b = strict_context(authority: "server")
      lax = Fixtures.server_context
      current = lax

      main = Fixtures.server_context
      main.on_server_name { |name| current if name == "server.example" }
      tls = Ngtcp2::ServerTLS.new(main, alpn: Fixtures::ALPN, early_data: true)

      # 1) Lax -> strict behind on_server_name must invalidate old tickets and drop 0-RTT.
      tickets = [] of Ngtcp2::SessionTicket
      callbacks = Ngtcp2::Callbacks.new.on_session_ticket { |_, ticket| tickets << ticket }
      Pair.open(callbacks, server_tls: tls) { }

      current = ca_a
      received_early = false
      server_callbacks = Ngtcp2::Callbacks.new.on_stream_data { |_, _, _| received_early = true }
      pair = Pair.new(server_callbacks: server_callbacks, server_tls: tls, ticket: tickets.last, early_data: true)
      stream = pair.client.open_bidi_stream
      pair.send(pair.client, stream, "GET /secret".to_slice, fin: true)
      expect_raises(Ngtcp2::CertificateError) { pair.handshake }.alert.should eq 116
      received_early.should be_false
      pair.destroy

      # 2) CA A -> CA B behind on_server_name must invalidate tickets issued under CA A.
      tickets.clear
      Pair.open(callbacks, server_tls: tls, client_tls: client_with_certificate) { }
      current = ca_b
      reject 48, tls, client_tls: client_with_certificate, ticket: tickets.last
    end

    it "applies verify params of an unprepared on_server_name host with stdlib ALPN" do
      main = strict_context
      host = strict_context
      host.alpn_protocol = Fixtures::ALPN.first
      SpecOpenSSL.x509_verify_param_set_depth(Ngtcp2::LibOpenSSLExt.ctx_get0_param(host), 0)
      main.on_server_name { |name| host if name == "server.example" }
      tls = Ngtcp2::ServerTLS.new(main, alpn: Fixtures::ALPN)

      Pair.open(server_tls: tls, client_tls: client_with_certificate) do |pair|
        param = LibSSL.ssl_get0_param(pair.server.@native.ssl)
        Ngtcp2::LibOpenSSLExt.x509_verify_param_get_depth(param).should eq 0
      end
    end

    it "does not leak the main context's custom verify callback into hosts" do
      main = strict_context(authority: "server")
      accept_all = ->(_ok : LibC::Int, _ctx : LibCrypto::X509_STORE_CTX) { 1 }
      LibSSL.ssl_ctx_set_verify(main, REQUIRE, accept_all)
      host = strict_context(authority: "server")
      tls = server(main, {"server.example" => host})

      reject 48, tls, client_tls: client_with_certificate
    end

    it "does not bypass mTLS by resuming under a different SNI spelling" do
      strict = strict_context
      main = Fixtures.server_context
      Ngtcp2::ServerTLS.new(strict, alpn: Fixtures::ALPN)
      main.on_server_name { |name| strict if name == "server.example" }
      tls = Ngtcp2::ServerTLS.new(main, alpn: Fixtures::ALPN)

      {"SERVER.example", "server.example."}.each do |alt_sni|
        tickets = [] of Ngtcp2::SessionTicket
        callbacks = Ngtcp2::Callbacks.new.on_session_ticket { |_, ticket| tickets << ticket }
        pair = Pair.new(callbacks, server_tls: tls, server_name: "server.example")
        LibSSL.ssl_ctrl(pair.client.@native.ssl, Ngtcp2::LibOpenSSLExt::CTRL_SET_TLSEXT_HOSTNAME, 0, alt_sni.to_unsafe.as(Void*)).should eq 1
        pair.handshake
        pair.destroy

        lax = tickets.last
        moved = Ngtcp2::SessionTicket.new("server.example", lax.alpn, lax.version, true, false, lax.transport_params, lax.session, lax.trust)
        reject 116, tls, ticket: moved
      end
    end

    it "does not leak verification flags or depth between main and host contexts" do
      no_check_time = 0x200000_u64 # X509_V_FLAG_NO_CHECK_TIME
      main = Fixtures.server_context
      main_param = Ngtcp2::LibOpenSSLExt.ctx_get0_param(main)
      LibCrypto.x509_verify_param_set_flags(main_param, LibCrypto::X509VerifyFlags.new(no_check_time))
      SpecOpenSSL.x509_verify_param_set_depth(main_param, 0)
      host = strict_context
      tls = server(main, {"server.example" => host})

      Pair.open(server_tls: tls, client_tls: client_with_certificate) do |pair|
        param = LibSSL.ssl_get0_param(pair.server.@native.ssl)
        (Ngtcp2::LibOpenSSLExt.x509_verify_param_get_flags(param) & no_check_time).should eq 0
        Ngtcp2::LibOpenSSLExt.x509_verify_param_get_depth(param).should_not eq 0
      end
    end

    it "invalidates old tickets and 0-RTT when a context tightens its verify policy" do
      ctx = Fixtures.server_context
      lax_tls = Ngtcp2::ServerTLS.new(ctx, alpn: Fixtures::ALPN, early_data: true)
      tickets = [] of Ngtcp2::SessionTicket
      callbacks = Ngtcp2::Callbacks.new.on_session_ticket { |_, ticket| tickets << ticket }
      Pair.open(callbacks, server_tls: lax_tls) { }

      ctx.ca_certificates = "#{Fixtures::DIRECTORY}/ca.crt"
      ctx.verify_mode = REQUIRE
      strict_tls = Ngtcp2::ServerTLS.new(ctx, alpn: Fixtures::ALPN, early_data: true)

      received_early = false
      server_callbacks = Ngtcp2::Callbacks.new.on_stream_data { |_, _, _| received_early = true }
      pair = Pair.new(server_callbacks: server_callbacks, server_tls: strict_tls, ticket: tickets.last, early_data: true)
      stream = pair.client.open_bidi_stream
      pair.send(pair.client, stream, "GET /secret".to_slice, fin: true)
      expect_raises(Ngtcp2::CertificateError) { pair.handshake }.alert.should eq 116
      received_early.should be_false
      pair.destroy
    end

    it "rejects combining hosts: with on_server_name and keeps hosts: authoritative if set later" do
      main = Fixtures.server_context
      lax = Fixtures.server_context
      strict = strict_context
      main.on_server_name { |_| lax }
      expect_raises(ArgumentError, "on_server_name") { server(main, {"server.example" => strict}) }

      late_main = Fixtures.server_context
      tls = server(late_main, {"server.example" => strict})
      tls.prepare(lax)
      late_main.on_server_name { |_| lax }

      reject 116, tls
      Pair.open(server_tls: tls, client_tls: client_with_certificate) do |pair|
        pair.server.peer_certificate.should_not(be_nil).der.should eq Fixtures.der("client")
      end
    end

    it "keeps host ALPN and mTLS working when alpn_protocol= is set on a host context afterwards" do
      {"h2", Fixtures::ALPN.first}.each do |other_alpn|
        host = strict_context
        tls = server(Fixtures.server_context, {"server.example" => host})
        host.alpn_protocol = other_alpn

        reject 116, tls
        Pair.open(server_tls: tls, client_tls: client_with_certificate) do |pair|
          pair.client.alpn.should eq Fixtures::ALPN.first
          pair.server.peer_certificate.should_not(be_nil).der.should eq Fixtures.der("client")
        end
      end
    end

    it "does not silently skip mTLS when an on_server_name hook returns a context with stdlib ALPN" do
      host = strict_context
      host.alpn_protocol = Fixtures::ALPN.first
      main = Fixtures.server_context
      main.on_server_name { |name| host if name == "server.example" }
      tls = Ngtcp2::ServerTLS.new(main, alpn: Fixtures::ALPN)

      reject 116, tls

      # Preparing the hook context restores normal ALPN and client-cert verification.
      tls.prepare(host)
      reject 116, tls
      Pair.open(server_tls: tls, client_tls: client_with_certificate) do |pair|
        pair.client.alpn.should eq Fixtures::ALPN.first
        pair.server.peer_certificate.should_not(be_nil).der.should eq Fixtures.der("client")
      end
    end

    it "includes CRLs, store flags, and verify purpose in trust_digest so tickets cannot bypass updates" do
      base = strict_context
      base_digest = Ngtcp2::ServerTLS.new(base, alpn: Fixtures::ALPN).@main_policy

      with_store_flag = strict_context
      store_param = Ngtcp2::LibOpenSSLExt.x509_store_get0_param(LibSSL.ssl_ctx_get_cert_store(with_store_flag))
      LibCrypto.x509_verify_param_set_flags(store_param, LibCrypto::X509VerifyFlags.new(0x4_u64)) # X509_V_FLAG_CRL_CHECK
      Ngtcp2::ServerTLS.new(with_store_flag, alpn: Fixtures::ALPN).@main_policy.should_not eq base_digest

      with_purpose = strict_context
      SpecOpenSSL.x509_verify_param_set_purpose(Ngtcp2::LibOpenSSLExt.ctx_get0_param(with_purpose), 4).should eq 1
      Ngtcp2::ServerTLS.new(with_purpose, alpn: Fixtures::ALPN).@main_policy.should_not eq base_digest

      with_crl = strict_context
      crl_der = "308196303e300a06082a8648ce3d04030230123110300e06035504030c07746573742d6361170d3236313232373031343030375a170d3236313232383031343030375a300a06082a8648ce3d0403020348003045022100901178af18b5ecd4b4ffc2cfc3de62643795f93f2b741c9d489de4a86fd479e8022018c35980876e0dca830b3d9c6c96e0c2fa7304bfe33aa85289e157a1d3ae6a8b".hexbytes
      ptr = crl_der.to_unsafe
      crl = SpecOpenSSL.d2i_x509_crl(nil, pointerof(ptr), crl_der.size)
      crl.null?.should be_false
      begin
        SpecOpenSSL.x509_store_add_crl(LibSSL.ssl_ctx_get_cert_store(with_crl), crl).should eq 1
      ensure
        SpecOpenSSL.x509_crl_free(crl)
      end
      Ngtcp2::ServerTLS.new(with_crl, alpn: Fixtures::ALPN).@main_policy.should_not eq base_digest
    end

    it "preserves a store-level verify callback on contexts without a context-level callback" do
      ctx = strict_context
      reject_all = ->(_ok : LibC::Int, _ctx : LibCrypto::X509_STORE_CTX) { 0 }
      SpecOpenSSL.x509_store_set_verify_cb(
        LibSSL.ssl_ctx_get_cert_store(ctx),
        reject_all.pointer.as(Ngtcp2::LibOpenSSLExt::VerifyCallback),
      )
      tls = Ngtcp2::ServerTLS.new(ctx, alpn: Fixtures::ALPN)

      pair = Pair.new(server_tls: tls, client_tls: client_with_certificate)
      expect_raises(Ngtcp2::CryptoError) { pair.handshake }.alert.should eq 80
      pair.destroy
    end

    it "pins main context when on_server_name returns nil on the first call and another context on the second" do
      main = strict_context
      other = Fixtures.server_context
      calls = 0
      main.on_server_name do |_|
        calls += 1
        calls == 1 ? nil : other
      end
      tls = Ngtcp2::ServerTLS.new(main, alpn: Fixtures::ALPN)
      tls.prepare(other)

      # Main requires a client certificate, so pinning nil -> main rejects an unauthenticated client.
      reject 116, tls
    end

    it "uses a dedicated verify cert store for callbacks and trust_digest, includes security_level, and refreshes cached hook policies in prepare" do
      base = strict_context
      base_digest = Ngtcp2::ServerTLS.new(base, alpn: Fixtures::ALPN).@main_policy

      # Security level change changes the digest.
      higher_level = strict_context
      higher_level.security_level = 3
      Ngtcp2::ServerTLS.new(higher_level, alpn: Fixtures::ALPN).@main_policy.should_not eq base_digest

      # Separate verify cert store (SSL_CTRL_SET_VERIFY_CERT_STORE = 106):
      # its callback is enforced and its contents determine the digest.
      ctx = strict_context
      store = SpecOpenSSL.x509_store_new
      begin
        SpecOpenSSL.x509_store_load_locations(store, "#{Fixtures::DIRECTORY}/ca.crt", nil).should eq 1
        reject_all = ->(_ok : LibC::Int, _ctx : LibCrypto::X509_STORE_CTX) { 0 }
        SpecOpenSSL.x509_store_set_verify_cb(store, reject_all.pointer.as(Ngtcp2::LibOpenSSLExt::VerifyCallback))
        LibSSL.ssl_ctx_ctrl(ctx, 106, 1, store.as(Void*)).should eq 1
      ensure
        SpecOpenSSL.x509_store_free(store)
      end
      tls = Ngtcp2::ServerTLS.new(ctx, alpn: Fixtures::ALPN)
      pair = Pair.new(server_tls: tls, client_tls: client_with_certificate)
      expect_raises(Ngtcp2::CryptoError) { pair.handshake }.alert.should eq 80
      pair.destroy

      # Hook policy caching and refresh via ServerTLS#prepare.
      hook_ctx = strict_context
      main = Fixtures.server_context
      main.on_server_name { |name| hook_ctx if name == "server.example" }
      hook_tls = Ngtcp2::ServerTLS.new(main, alpn: Fixtures::ALPN)
      hook_tls.prepare(hook_ctx)
      before = hook_tls.@hook_policies[hook_ctx.to_unsafe.as(Void*)][1]
      hook_ctx.security_level = 3
      hook_tls.prepare(hook_ctx)
      hook_tls.@hook_policies[hook_ctx.to_unsafe.as(Void*)][1].should_not eq before
    end

    it "ignores a cached hook policy that belongs to another context at the same address" do
      old = strict_context(authority: "ca")
      current = old
      main = Fixtures.server_context
      main.on_server_name { |name| current if name == "server.example" }
      tls = Ngtcp2::ServerTLS.new(main, alpn: Fixtures::ALPN)

      tickets = [] of Ngtcp2::SessionTicket
      callbacks = Ngtcp2::Callbacks.new.on_session_ticket { |_, ticket| tickets << ticket }
      Pair.open(callbacks, server_tls: tls, client_tls: client_with_certificate) { }

      current = strict_context(authority: "server")
      # As if the SSL_CTX* of *old* had been freed and given to *current*.
      tls.@hook_policies[current.to_unsafe.as(Void*)] = tls.@hook_policies[old.to_unsafe.as(Void*)]
      reject 48, tls, client_tls: client_with_certificate, ticket: tickets.last
    end
  end

  describe ".requested_name" do
    it "reads the raw extension, and ignores malformed ones" do
      extension = Bytes[0, 7, 0, 0, 4, 'A'.ord, '.'.ord, 'b'.ord, '.'.ord]
      Ngtcp2::ServerTLS.requested_name(extension).should eq "A.b."
      (0...extension.size).each { |size| Ngtcp2::ServerTLS.requested_name(extension[0, size]).should be_nil }
      extension[2] = 1
      Ngtcp2::ServerTLS.requested_name(extension).should be_nil
    end
  end
end
