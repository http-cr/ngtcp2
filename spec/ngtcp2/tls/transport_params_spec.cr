require "../../spec_helper"

# RFC 9001 section 8.2.
describe "the quic_transport_parameters extension" do
  it "is required from clients" do
    context = OpenSSL::SSL::Context::Client.insecure
    context.alpn_protocol = "spec"
    plain = PlainTLS.new(context, server: false)
    hello = plain.exchange([] of Bytes)
    hello.size.should eq 1

    pair = Pair.new
    # The server does not get to see the packet.
    header = Ngtcp2::Packet.accept(pair.buffer[0, pair.client.write_packet(pair.buffer, pair.now).size]).should_not(be_nil)
    server = Ngtcp2::Connection.server(tls: Fixtures.server_tls, header: header, path: pair.client.path)
    error = expect_raises(Ngtcp2::CryptoError, "missing extension") { server.receive_message(:initial, hello.first) }
    error.alert.should eq 109
    Ngtcp2::CloseInfo.for(error).should_not(be_nil).error_code.should eq 0x16d
    server.destroy
    pair.destroy
    plain.free
  end

  {false, true}.each do |early_data|
    it "is required from servers #{early_data ? "with" : "without"} early data" do
      tls = Fixtures.server_tls(early_data: true)
      ticket = nil
      callbacks = Ngtcp2::Callbacks.new.on_session_ticket { |_, value| ticket = value }
      Pair.open(callbacks, server_tls: tls) { }

      pair = Pair.new(ticket: early_data ? ticket : nil, early_data: early_data)
      hello = PlainTLS.capture(pair.client.@native.ssl) { pair.client.write_packet(pair.buffer, pair.now) }
      context = Fixtures.server_context
      context.alpn_protocol = "spec"
      plain = PlainTLS.new(context, server: true)
      flight = plain.exchange(hello)
      flight.size.should eq 5

      pair.client.receive_message(:initial, flight.shift)
      flight.pop.tap do |finished|
        flight.each { |message| pair.client.receive_message(:handshake, message) }
        error = expect_raises(Ngtcp2::CryptoError, "missing extension") { pair.client.receive_message(:handshake, finished) }
        error.alert.should eq 109
        Ngtcp2::CloseInfo.for(error).should_not(be_nil).error_code.should eq 0x16d
      end
      pair.destroy
      plain.free
    end
  end
end
