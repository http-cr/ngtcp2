require "../spec_helper"

private def ticket_from(server_tls, client_tls = Fixtures.client_tls, server_params = Fixtures.params, server_name = "server.example",
                        version = Ngtcp2::QUIC_V1) : Ngtcp2::SessionTicket
  tickets = [] of Ngtcp2::SessionTicket
  client = Ngtcp2::Callbacks.new.on_session_ticket { |_, ticket| tickets << ticket }
  Pair.open(client, client_tls: client_tls, server_tls: server_tls, server_params: server_params, server_name: server_name, version: version) do |pair|
    pair.client.session_resumed?.should be_false
    pair.client.early_data_status.not_offered?.should be_true
  end
  tickets.last
end

# Sends a request as early data, and returns what the server saw of it.
private def resume(ticket, server_tls, server_params = Fixtures.params, early_data = true, client_tls = Fixtures.client_tls, &)
  requests = [] of {String, Bool}
  rejected = 0
  client = Ngtcp2::Callbacks.new.on_early_data_rejected { rejected += 1 }
  server = Ngtcp2::Callbacks.new.on_stream_data { |_, _, data, _, _, early| requests << {String.new(data), early} }
  pair = Pair.new(client, server, client_tls: client_tls, server_tls: server_tls, server_params: server_params, ticket: ticket, early_data: early_data)
  begin
    yield pair
    {requests, rejected}
  ensure
    pair.destroy
  end
end

describe "session resumption" do
  it "resumes without early data" do
    tls = Fixtures.server_tls
    ticket = ticket_from(tls)
    ticket.early_data?.should be_false
    ticket.server_name.should eq "server.example"
    ticket.alpn.should eq "spec"
    ticket.version.should eq Ngtcp2::QUIC_V1
    ticket.verified?.should be_true
    resume(ticket, tls) do |pair|
      pair.client.open_bidi_stream?.should be_nil
      pair.handshake
      pair.client.session_resumed?.should be_true
      pair.server.session_resumed?.should be_true
      pair.client.early_data_status.not_offered?.should be_true
      pair.client.peer_certificate.should_not(be_nil).der.should eq Fixtures.der("server")
    end
  end

  it "sends early data in the first flight" do
    tls = Fixtures.server_tls(early_data: true)
    ticket = Ngtcp2::SessionTicket.new(ticket_from(tls).to_slice)
    ticket.early_data?.should be_true
    requests, rejected = resume(ticket, tls) do |pair|
      pair.client.early_data_status.pending?.should be_true
      id = pair.client.open_bidi_stream
      pair.send(pair.client, id, "early".to_slice, fin: true)
      pair.transmit(from_client: true)
      # The server has not sent anything yet.
      pair.server.stats.packets_sent.should eq 0
      pair.server.early_data_status.accepted?.should be_true
      pair.handshake
      pair.client.early_data_status.accepted?.should be_true
      pair.client.session_resumed?.should be_true
    end
    requests.should eq [{"early", true}]
    rejected.should eq 0
  end

  it "accepts a ticket for early data only once" do
    tls = Fixtures.server_tls(early_data: true)
    ticket = ticket_from(tls)
    statuses = Array.new(2) do
      status = nil
      resume(ticket, tls) do |pair|
        pair.handshake
        status = pair.client.early_data_status
      end
      status
    end
    statuses.should eq [Ngtcp2::EarlyDataStatus::Accepted, Ngtcp2::EarlyDataStatus::Rejected]
  end

  it "starts over when early data is rejected" do
    ticket = ticket_from(Fixtures.server_tls(early_data: true))
    # Another server, which cannot decrypt the ticket.
    requests, rejected = resume(ticket, Fixtures.server_tls(early_data: true)) do |pair|
      id = pair.client.open_bidi_stream
      pair.send(pair.client, id, "early".to_slice)
      pair.client.unacknowledged_bytes(id).should eq 5
      pair.handshake
      pair.client.early_data_status.rejected?.should be_true
      pair.client.session_resumed?.should be_false
      pair.server.early_data_status.not_offered?.should be_true
      pair.client.unacknowledged_bytes(id).should eq 0
      pair.client.write_stream(pair.buffer, id, "x".to_slice, pair.now).status.stream_not_found?.should be_true
      pair.client.open_bidi_stream.should eq id
      pair.send(pair.client, id, "again".to_slice)
    end
    requests.should eq [{"again", false}]
    rejected.should eq 1
  end

  it "is refused by a server whose limits changed" do
    tls = Fixtures.server_tls(early_data: true)
    ticket = ticket_from(tls)
    params = Fixtures.params
    params.initial_max_data = 1000
    resume(ticket, tls, params) do |pair|
      pair.handshake
      pair.client.session_resumed?.should be_false
      pair.client.early_data_status.rejected?.should be_true
    end
  end

  if Ngtcp2.reset_stream_at?
    it "is refused by a server that does not know partial delivery any more" do
      tls = Fixtures.server_tls(early_data: true)
      params = Fixtures.params
      params.reset_stream_at = true
      ticket = ticket_from(tls, server_params: params)
      resume(ticket, tls, params) do |pair|
        pair.client.remote_transport_params.try(&.reset_stream_at?).should be_true
        pair.handshake
        pair.client.early_data_status.accepted?.should be_true
      end
      resume(ticket_from(tls, server_params: params), tls) do |pair|
        pair.handshake
        pair.client.early_data_status.rejected?.should be_true
        pair.client.remote_transport_params.try(&.reset_stream_at?).should be_false
      end
    end
  end

  it "is refused by a server on which something else changed that early data relies on" do
    context = Fixtures.server_context
    tls = {"a", "a", "b"}.map do |settings|
      Ngtcp2::ServerTLS.new(context, alpn: Fixtures::ALPN, early_data: true, early_data_context: settings.to_slice)
    end
    {tls[1] => true, tls[2] => false}.each do |other, accepted|
      resume(ticket_from(tls[0]), other) do |pair|
        pair.handshake
        pair.client.early_data_status.accepted?.should eq accepted
        pair.client.session_resumed?.should eq accepted
      end
    end
  end

  it "does not send early data unless asked to" do
    tls = Fixtures.server_tls(early_data: true)
    resume(ticket_from(tls), tls, early_data: false) do |pair|
      pair.client.open_bidi_stream?.should be_nil
      pair.handshake
      pair.client.session_resumed?.should be_true
      pair.client.early_data_status.not_offered?.should be_true
    end
  end

  it "requires the ticket to fit the connection" do
    ticket = ticket_from(Fixtures.server_tls)
    expect_raises(ArgumentError, %(is for server name "server.example", not "a.wild.example")) { Pair.new(ticket: ticket, server_name: "a.wild.example") }
    expect_raises(ArgumentError, "is for QUIC version 0x1") { Pair.new(ticket: ticket, version: Ngtcp2::QUIC_V2) }
    expect_raises(ArgumentError, %(is for application protocol "spec")) { Pair.new(ticket: ticket, client_tls: Fixtures.client_tls(alpn: {"other"})) }
  end

  it "does not let verification be circumvented" do
    context = Fixtures.client_context
    context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
    insecure = Ngtcp2::ClientTLS.new(context, alpn: Fixtures::ALPN)
    ticket = ticket_from(Fixtures.server_tls, client_tls: insecure)
    ticket.verified?.should be_false
    expect_raises(ArgumentError, "was not verified") { Pair.new(ticket: ticket) }

    calls = 0
    rejecting = Fixtures.client_tls(verifier: ->(_certificate : Ngtcp2::Certificate) { calls += 1; false })
    expect_raises(Ngtcp2::CertificateError, "rejected by verifier") { Pair.new(ticket: ticket, client_tls: rejecting) }
    calls.should eq 1
    accepting = Fixtures.client_tls(verifier: ->(certificate : Ngtcp2::Certificate) { certificate.der == Fixtures.der("server") })
    Pair.new(ticket: ticket, client_tls: accepting).destroy
  end
end

# Contexts of clients that verify differently from `Fixtures.client_context`.
private def other_contexts
  more = Fixtures.client_context
  more.ca_certificates = "#{Fixtures::DIRECTORY}/server.crt"
  flags = Fixtures.client_context
  flags.add_x509_verify_flags(OpenSSL::SSL::X509VerifyFlags::X509_STRICT)
  {"other authorities" => OpenSSL::SSL::Context::Client.new, "more authorities" => more, "other flags" => flags}
end

describe Ngtcp2::SessionTicket do
  other_contexts.each do |difference, context|
    it "is only for clients that trust the same: #{difference}" do
      ticket = ticket_from(Fixtures.server_tls)
      Pair.new(ticket: ticket, client_tls: Fixtures.client_tls).destroy
      tls = Ngtcp2::ClientTLS.new(context, alpn: Fixtures::ALPN)
      expect_raises(ArgumentError, "verified with other authorities") { Pair.new(ticket: ticket, client_tls: tls) }

      # Whoever does not verify does not mind.
      context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      Pair.new(ticket: ticket, client_tls: Ngtcp2::ClientTLS.new(context, alpn: Fixtures::ALPN)).destroy
    end
  end

  it "survives serialization, and rejects anything else" do
    ticket = ticket_from(Fixtures.server_tls(early_data: true))
    bytes = ticket.to_slice
    copy = Ngtcp2::SessionTicket.new(bytes)
    copy.to_slice.should eq bytes
    {copy.server_name, copy.alpn, copy.version, copy.verified?, copy.early_data?}.should eq({"server.example", "spec", 1_u32, true, true})
    (0...bytes.size).each do |size|
      expect_raises(ArgumentError, "Truncated session ticket") { Ngtcp2::SessionTicket.new(bytes[0, size]) }
    end
    expect_raises(ArgumentError, "Not a session ticket") { Ngtcp2::SessionTicket.new(Bytes.new(50)) }
    expect_raises(ArgumentError, "Trailing data") { Ngtcp2::SessionTicket.new(bytes + Bytes[0]) }
    ticket.inspect.should_not contain "session="
  end

  it "rejects garbage inside" do
    trust = Fixtures.client_tls.trust
    ticket = Ngtcp2::SessionTicket.new("server.example", "spec", 1_u32, true, true, Bytes[1, 2, 3], Bytes[1, 2, 3], trust)
    expect_raises(Ngtcp2::Error, "Invalid session ticket") { Pair.new(ticket: ticket) }
    good = ticket_from(Fixtures.server_tls(early_data: true))
    bad = Ngtcp2::SessionTicket.new("server.example", "spec", 1_u32, true, true, Bytes[1, 2, 3], good.session, trust)
    expect_raises(ArgumentError, "Invalid transport parameters") { Pair.new(ticket: bad, early_data: true) }
  end
end
