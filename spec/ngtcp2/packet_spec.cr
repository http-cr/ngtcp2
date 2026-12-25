require "../spec_helper"

private CLIENT = Socket::IPAddress.new("192.0.2.1", 5000)

private def initial_packet(version = Ngtcp2::QUIC_V1, token = Bytes.empty, scid = Ngtcp2::ConnectionID.random(5),
                           dcid = Ngtcp2::ConnectionID.random(12)) : Bytes
  client = Ngtcp2::Connection.client(tls: Fixtures.client_tls, server_name: "server.example",
    path: Ngtcp2::Path.new(Pair::CLIENT_ADDRESS, Pair::SERVER_ADDRESS), version: version, scid: scid, dcid: dcid, token: token)
  buffer = Bytes.new(1200)
  size = client.write_packet(buffer).size
  client.destroy
  buffer[0, size]
end

describe Ngtcp2::Packet do
  scid = Ngtcp2::ConnectionID.new(Bytes[1, 2, 3])
  dcid = Ngtcp2::ConnectionID.new(Bytes[1, 2, 3, 4, 5, 6, 7, 8, 9])

  describe ".decode_version_cid" do
    it "decodes long headers" do
      ids = Ngtcp2::Packet.decode_version_cid(initial_packet(scid: scid, dcid: dcid), 16).should_not(be_nil)
      {ids.version, ids.long_header?, ids.negotiation_required?}.should eq({1_u32, true, false})
      ids.dcid.should eq dcid.bytes
      ids.scid.should eq scid.bytes
    end

    it "decodes short headers with the given size, including zero" do
      packet = Bytes[0x40, 1, 2, 3, 4]
      ids = Ngtcp2::Packet.decode_version_cid(packet, 3).should_not(be_nil)
      {ids.version, ids.long_header?, ids.dcid, ids.scid}.should eq({0_u32, false, Bytes[1, 2, 3], Bytes.empty})
      Ngtcp2::Packet.decode_version_cid(packet, 0).should_not(be_nil).dcid.should be_empty
      Ngtcp2::Packet.decode_version_cid(packet, 5).should be_nil
      expect_raises(ArgumentError) { Ngtcp2::Packet.decode_version_cid(packet, 21) }
    end

    it "decodes long connection IDs of unknown versions" do
      packet = Bytes.new(1200, 0xaa)
      Bytes[0xc0, 0x55, 0x55, 0x55, 0x55, 200].copy_to(packet)
      packet[206] = 100
      ids = Ngtcp2::Packet.decode_version_cid(packet, 16).should_not(be_nil)
      {ids.version, ids.negotiation_required?, ids.dcid.size, ids.scid.size}.should eq({0x55555555_u32, true, 200, 100})
    end

    it "drops what must not be answered" do
      packet = initial_packet
      packet[1] = 0x55
      Ngtcp2::Packet.decode_version_cid(packet[0, 1199], 16).should be_nil
      Ngtcp2::Packet.decode_version_cid(Bytes.empty, 16).should be_nil
      Ngtcp2::Packet.decode_version_cid(Bytes[0xc0, 0, 0], 16).should be_nil
    end
  end

  describe ".accept" do
    it "accepts Initial packets" do
      header = Ngtcp2::Packet.accept(initial_packet(token: "token".to_slice, scid: scid, dcid: dcid)).should_not(be_nil)
      header.type.initial?.should be_true
      {header.version, header.dcid, header.scid, header.token}.should eq({1_u32, dcid, scid, "token".to_slice})
      Ngtcp2::Packet.accept(initial_packet(scid: Ngtcp2::ConnectionID::EMPTY)).should_not(be_nil).scid.should be_empty
    end

    it "rejects everything else" do
      Ngtcp2::Packet.accept(initial_packet[0, 1000]).should be_nil
      Ngtcp2::Packet.accept(initial_packet(dcid: dcid).dup.tap { |packet| packet[1] = 0x55 }).should be_nil
      Ngtcp2::Packet.accept(Bytes.new(1200, 0x40)).should be_nil
      Ngtcp2::Packet.accept(Bytes.empty).should be_nil
    end
  end

  it "decodes headers" do
    header = Ngtcp2::Packet.decode_long(initial_packet(Ngtcp2::QUIC_V2, scid: scid, dcid: dcid)).should_not(be_nil)
    {header.type, header.version, header.dcid, header.scid}.should eq({Ngtcp2::PacketType::Initial, Ngtcp2::QUIC_V2, dcid, scid})
    header.token.should be_empty
    Ngtcp2::Packet.decode_long(Bytes[0x40, 1]).should be_nil

    header = Ngtcp2::Packet.decode_short(Bytes[0x40, 1, 2, 3, 0], 3).should_not(be_nil)
    {header.type, header.dcid}.should eq({Ngtcp2::PacketType::OneRTT, scid})
    Ngtcp2::Packet.decode_short(Bytes[0x40, 1, 2], 0).should_not(be_nil).dcid.should be_empty
    Ngtcp2::Packet.decode_short(Bytes[0x40, 1], 3).should be_nil
  end

  it "writes Version Negotiation packets" do
    packet = initial_packet(scid: scid, dcid: dcid)
    packet[1] = 0x55
    request = Ngtcp2::Packet.decode_version_cid(packet, 16).should_not(be_nil)
    dest = Bytes.new(100)
    size = Ngtcp2::Packet.write_version_negotiation(dest, request)
    # RFC 9000 section 17.2.1, with the connection IDs swapped.
    dest[0].bit(7).should eq 1
    dest[1, size - 1].should eq Bytes[0, 0, 0, 0, 3] + scid.bytes + Bytes[9] + dcid.bytes +
                                Bytes[0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf, 0x1a, 0x2a, 0x3a, 0x4a]
    expect_raises(Ngtcp2::LibraryError) { Ngtcp2::Packet.write_version_negotiation(Bytes.new(10), request) }.code.no_buffer?.should be_true
    expect_raises(ArgumentError) { Ngtcp2::Packet.write_version_negotiation(dest, request, [] of UInt32) }
    expect_raises(ArgumentError, "client's version") { Ngtcp2::Packet.write_version_negotiation(dest, request, [1_u32, request.version]) }

    # A client ignores the packet if it contains its own version.
    IO::ByteFormat::BigEndian.encode(Ngtcp2::Packet::GREASE_VERSION, packet[1, 4])
    request = Ngtcp2::Packet.decode_version_cid(packet, 16).should_not(be_nil)
    size = Ngtcp2::Packet.write_version_negotiation(dest, request)
    offered = IO::ByteFormat::BigEndian.decode(UInt32, dest[size - 4, 4])
    offered.should_not eq request.version
    Ngtcp2.reserved_version?(offered).should be_true
    short = Ngtcp2::Packet.decode_version_cid(Bytes[0x40, 1], 1).should_not(be_nil)
    expect_raises(ArgumentError) { Ngtcp2::Packet.write_version_negotiation(dest, short) }
  end

  it "writes stateless resets smaller than their trigger" do
    token = Ngtcp2::StatelessResetToken.random
    dest = Bytes.new(100)
    {1200 => 42, 43 => 42, 42 => 41, 22 => 21, 21 => 0, 0 => 0}.each do |trigger, expected|
      size = Ngtcp2::Packet.write_stateless_reset(dest, token, trigger)
      size.should eq expected
      next if size == 0
      dest[size - 16, 16].should eq token.bytes
      # Looks like a short header packet.
      (dest[0] & 0xc0).should eq 0x40
    end
  end

  describe "address validation with Retry" do
    it "completes, and is authenticated" do
      secret = Ngtcp2::TokenSecret.random
      path = Ngtcp2::Path.new(CLIENT, Pair::SERVER_ADDRESS)
      back = Ngtcp2::Path.new(Pair::SERVER_ADDRESS, CLIENT)
      client = Ngtcp2::Connection.client(tls: Fixtures.client_tls, server_name: "server.example", path: path, transport_params: Fixtures.params)
      buffer, reply = Bytes.new(1452), Bytes.new(1452)
      first = Ngtcp2::Packet.accept(buffer[0, client.write_packet(buffer).size]).should_not(be_nil)
      first.token.should be_empty

      retry_scid = Ngtcp2::ConnectionID.random(18)
      token = secret.retry_token(first.version, CLIENT, retry_scid, first.dcid)
      expect_raises(ArgumentError, "new connection ID") { Ngtcp2::Packet.write_retry(reply, first, first.dcid, token) }
      expect_raises(ArgumentError, "needs a token") { Ngtcp2::Packet.write_retry(reply, first, retry_scid, Bytes.empty) }
      size = Ngtcp2::Packet.write_retry(reply, first, retry_scid, token)
      header = Ngtcp2::Packet.decode_long(reply[0, size]).should_not(be_nil)
      {header.type, header.scid}.should eq({Ngtcp2::PacketType::Retry, retry_scid})
      client.read_packet(path, reply[0, size])
      client.after_retry?.should be_true

      size = client.write_packet(buffer).size
      second = Ngtcp2::Packet.accept(buffer[0, size]).should_not(be_nil)
      second.dcid.should eq retry_scid
      second.token.should eq token
      original = secret.verify_retry_token(second.token, second.version, CLIENT, second.dcid)
      original.should eq first.dcid
      server = Ngtcp2::Connection.server(tls: Fixtures.server_tls, header: second, path: back, transport_params: Fixtures.params,
        retry_original_dcid: original)
      server.read_packet(back, buffer[0, size])
      10.times do
        while (result = client.write_packet(buffer)).packet?
          server.read_packet(back, buffer[0, result.size])
        end
        while (result = server.write_packet(buffer)).packet?
          client.read_packet(path, buffer[0, result.size])
        end
        break if server.handshake_completed?
      end
      server.handshake_completed?.should be_true
      client.remote_transport_params.should_not(be_nil).retry_source_connection_id.should eq retry_scid
      client.destroy
      server.destroy
    end

    it "refuses connections" do
      path = Ngtcp2::Path.new(CLIENT, Pair::SERVER_ADDRESS)
      client = Ngtcp2::Connection.client(tls: Fixtures.client_tls, server_name: "server.example", path: path)
      buffer, reply = Bytes.new(1452), Bytes.new(1452)
      header = Ngtcp2::Packet.accept(buffer[0, client.write_packet(buffer).size]).should_not(be_nil)
      size = Ngtcp2::Packet.write_connection_close(reply, header, :invalid_token, "stale")
      expect_raises(Ngtcp2::DrainingError) { client.read_packet(path, reply[0, size]) }
      close = client.remote_close.should_not(be_nil)
      {close.transport_error, close.reason_string}.should eq({Ngtcp2::TransportErrorCode::InvalidToken, "stale"})
      client.destroy
    end
  end

  it "lifts the amplification limit for validated addresses" do
    {false, true}.each do |validated|
      # The server repeats its flight because nothing is acknowledged.
      params = Fixtures.params
      params.max_idle_timeout = nil
      token = Ngtcp2::TokenSecret.random.address_token(Pair::CLIENT_ADDRESS)
      pair = Pair.new(address_validated: validated, token: token, client_params: params, server_params: params)
      pair.transmit(from_client: true)
      pair.drop = ->(_from_client : Bool, _data : Bytes) { true }
      10.times do
        pair.transmit(from_client: false)
        # There is nothing to wait for when the server may not send.
        break unless expiry = pair.server.expiry
        pair.now = expiry
        pair.server.handle_expiry(pair.now)
      end
      stats = pair.server.stats
      (stats.bytes_sent > 3 * stats.bytes_received).should eq validated
      pair.destroy
    end
  end

  it "needs a token to treat an address as validated" do
    pair = Pair.new(address_validated: true)
    expect_raises(ArgumentError, "Only a token in the header can validate the client's address") do
      pair.transmit(from_client: true)
    end
    pair.destroy
  end
end
