require "../../spec_helper"

private def close(pair : Pair, from_client : Bool, info : Ngtcp2::CloseInfo) : Int32
  sender = from_client ? pair.client : pair.server
  size = sender.write_close(pair.buffer, info, pair.now)
  if size > 0
    expect_raises(Ngtcp2::DrainingError) do
      pair.deliver(from_client, Pair::Datagram.new(pair.buffer[0, size].dup, sender.send_path, :not_ect))
    end
  end
  size
end

describe Ngtcp2::Connection do
  describe "#export_keying_material" do
    it "gives both sides the same" do
      Pair.open do |pair|
        material = pair.client.export_keying_material("EXPERIMENTAL-spec", "context".to_slice, size: 48)
        material.size.should eq 48
        pair.server.export_keying_material("EXPERIMENTAL-spec", "context".to_slice, size: 48).should eq material
        pair.server.export_keying_material("EXPERIMENTAL-spec", size: 48).should_not eq material
        pair.server.export_keying_material("EXPERIMENTAL-other", "context".to_slice, size: 48).should_not eq material
        pair.client.export_keying_material("EXPERIMENTAL-spec", size: 0).should be_empty
        expect_raises(ArgumentError) { pair.client.export_keying_material("EXPERIMENTAL-spec", size: -1) }
        expect_raises(ArgumentError) { pair.client.export_keying_material("EXPERIMENTAL-spec", size: 1_000_000) }
      end
    end

    it "is not possible before the handshake is complete" do
      pair = Pair.new
      expect_raises(Ngtcp2::InvalidStateError) { pair.client.export_keying_material("EXPERIMENTAL-spec", size: 32) }
      pair.destroy
    end
  end

  describe "#write_close" do
    {true, false}.each do |from_client|
      it "tells the peer why when the #{from_client ? "client" : "server"} closes" do
        Pair.open do |pair|
          closer, other = from_client ? {pair.client, pair.server} : {pair.server, pair.client}
          closer.local_close.should be_nil
          closer.remote_close.should be_nil
          info = Ngtcp2::CloseInfo.application(0x3ff, "so long")
          close(pair, from_client, info).should be > 0

          closer.closing?.should be_true
          closer.draining?.should be_false
          closer.local_close.should eq info
          closer.remote_close.should be_nil

          other.draining?.should be_true
          other.closing?.should be_false
          other.local_close.should be_nil
          remote = other.remote_close.should_not(be_nil)
          remote.type.application?.should be_true
          remote.error_code.should eq 0x3ff
          remote.reason_string.should eq "so long"
          other.write_close(pair.buffer, info, pair.now).should eq 0
          other.stateless_reset?.should be_false
        end
      end
    end

    {true, false}.each do |from_client|
      {true, false}.each do |application|
        it "cuts off long reasons when the #{from_client ? "client" : "server"} closes with #{application ? "an application" : "a transport"} error" do
          # 3 bytes per character.
          reason = "\u{20ac}" * 1000
          info = application ? Ngtcp2::CloseInfo.application(1, reason) : Ngtcp2::CloseInfo.transport(:internal_error, reason)
          Pair.open do |pair|
            closer, other = from_client ? {pair.client, pair.server} : {pair.server, pair.client}
            close(pair, from_client, info).should be > 0
            received = other.remote_close.should_not(be_nil)
            received.reason_string.should eq "\u{20ac}" * 341
            received.error_code.should eq info.error_code
            closer.local_close.should eq received
          end
        end
      end
    end

    it "cuts off long reasons during the handshake" do
      # The client has the keys of the server's first flight, but the server not
      # yet those of the client's.
      {true, false}.each do |from_client|
        pair = Pair.new
        pair.transmit(from_client: true)
        pair.transmit(from_client: false)
        pair.client.handshake_completed?.should be_true if from_client
        close(pair, from_client, Ngtcp2::CloseInfo.transport(:internal_error, "\u{20ac}" * 1000)).should be > 0
        other = from_client ? pair.server : pair.client
        other.remote_close.should_not(be_nil).reason_string.should eq "\u{20ac}" * 85
        pair.destroy
      end
    end

    # A server may send three times what it received, until it knows that the
    # client is where it says.
    it "leaves out a reason, and then the close, when there is no room" do
      results = Set({Bool, Int32?}).new
      info = Ngtcp2::CloseInfo.transport(:internal_error, "x" * 1000)
      # Longer protocols leave less room.
      {1, 120, 240}.each do |size|
        (0..8).each do |packets|
          alpn = {"x" * size}
          pair = Pair.new(client_tls: Fixtures.client_tls(alpn: alpn), server_tls: Fixtures.server_tls(alpn: alpn))
          pair.transmit(from_client: true)
          while packets > 0
            if pair.server.write_packet(pair.buffer, pair.now).packet?
              packets -= 1
            else
              expiry = pair.server.expiry.should_not(be_nil)
              # Only the idle timeout is left.
              break if expiry > 20_000_000_000
              pair.now = Math.max(pair.now, expiry)
              pair.server.handle_expiry(pair.now)
            end
          end
          written = pair.server.write_close(pair.buffer, info, pair.now)
          results << {written > 0, pair.server.local_close.try(&.reason.size)}
          pair.destroy
        end
      end
      results.should eq Set{ {true, 256}, {true, 0}, {false, nil} }
    end

    it "sends transport errors" do
      Pair.open do |pair|
        close(pair, true, Ngtcp2::CloseInfo.transport(:flow_control_error, "x"))
        remote = pair.server.remote_close.should_not(be_nil)
        remote.transport_error.should eq Ngtcp2::TransportErrorCode::FlowControlError
        remote.reason.should eq "x".to_slice
      end
    end

    it "makes reading raise, so that the packet can be sent again" do
      Pair.open do |pair|
        pair.client.write_close(pair.buffer, Ngtcp2::CloseInfo.transport(:no_error), pair.now)
        pair.server.open_uni_stream.try { |id| pair.server.write_stream(pair.buffer, id, "x".to_slice, pair.now) }
        expect_raises(Ngtcp2::ClosingError) { pair.client.read_packet(pair.client.path, pair.buffer[0, 100], pair.now) }
      end
    end

    it "sends nothing before anything was sent" do
      pair = Pair.new
      pair.client.write_close(pair.buffer, Ngtcp2::CloseInfo.transport(:no_error), pair.now).should eq 0
      pair.client.local_close.should be_nil
      pair.destroy
    end

    it "only sends errors" do
      Pair.open do |pair|
        info = Ngtcp2::CloseInfo.new(Ngtcp2::CloseType::IdleClose, 0_u64)
        expect_raises(ArgumentError, "Cannot be sent") { pair.client.write_close(pair.buffer, info, pair.now) }
      end
    end
  end

  describe "stateless resets" do
    it "end the connection" do
      secret = Ngtcp2::TokenSecret.random
      events = 0
      client = Ngtcp2::Callbacks.new.on_stateless_reset { events += 1 }
      Pair.open(client, reset_secret: secret) do |pair|
        # The server lost its state, and knows only what is in the packet.
        id = pair.client.open_uni_stream
        size = pair.client.write_stream(pair.buffer, id, Bytes.new(100), pair.now).size
        dcid = Ngtcp2::Packet.decode_version_cid(pair.buffer[0, size], 16).should_not(be_nil).dcid
        reset = Bytes.new(100)
        token = secret.stateless_reset_token(Ngtcp2::ConnectionID.new(dcid))
        size = Ngtcp2::Packet.write_stateless_reset(reset, token, size)
        expect_raises(Ngtcp2::DrainingError) { pair.client.read_packet(pair.client.path, reset[0, size], pair.now) }
        events.should eq 1
        pair.client.stateless_reset?.should be_true
        pair.client.draining?.should be_true
        pair.client.remote_close.should be_nil
      end
    end
  end

  describe "timers" do
    it "end an idle connection" do
      params = Fixtures.params
      params.max_idle_timeout = 5.seconds
      Pair.open(client_params: params) do |pair|
        start = pair.now
        error = expect_raises(Ngtcp2::IdleTimeoutError) { 10.times { pair.fire_timers } }
        (4_900_000_000..5_100_000_000).should contain(pair.now - start)
        error.code.idle_close?.should be_true
        Ngtcp2::CloseInfo.for(error).should be_nil
      end
    end

    it "keep a connection alive" do
      params = Fixtures.params
      params.max_idle_timeout = 5.seconds
      Pair.open(client_params: params) do |pair|
        pings = pair.server.stats.pings_received
        pair.client.keep_alive_timeout = 2.seconds
        start = pair.now
        while pair.now < start + 20_000_000_000
          pair.fire_timers
          pair.settle
        end
        (pair.server.stats.pings_received - pings).should be >= 9
        expect_raises(ArgumentError) { pair.client.keep_alive_timeout = 0.seconds }
        pair.client.keep_alive_timeout = nil
        expect_raises(Ngtcp2::IdleTimeoutError) { 10.times { pair.fire_timers } }
      end
    end

    it "limit the duration of the handshake" do
      settings = Ngtcp2::Settings.new
      settings.handshake_timeout = 3.seconds
      pair = Pair.new(client_settings: settings)
      pair.drop = ->(_from_client : Bool, _data : Bytes) { true }
      expect_raises(Ngtcp2::HandshakeTimeoutError) do
        100.times do
          while pair.client.write_packet(pair.buffer, pair.now).packet?
          end
          pair.now = pair.client.expiry.should_not(be_nil)
          pair.client.handle_expiry(pair.now)
        end
      end
      pair.now.should eq 4_000_000_000
      pair.destroy
    end

    it "send lost packets again" do
      received = IO::Memory.new
      server = Ngtcp2::Callbacks.new.on_stream_data { |_, _, data| received.write(data) }
      Pair.open(server_callbacks: server) do |pair|
        random = Random.new(42)
        pair.drop = ->(_from_client : Bool, _data : Bytes) { random.rand < 0.3 }
        data = Bytes.new(100_000) { |index| (index % 251).to_u8 }
        pair.send(pair.client, pair.client.open_uni_stream, data, fin: true)
        until received.size == data.size
          pair.fire_timers
          pair.settle
        end
        received.to_slice.should eq data
        pair.client.stats.packets_lost.should be > 0
        pair.client.stats.bytes_lost.should be > 0
      end
    end

    it "pace packets" do
      Pair.open do |pair|
        id = pair.client.open_uni_stream
        pair.client.send_quantum.should be >= 1200
        pair.client.write_stream(pair.buffer, id, Bytes.new(1000), pair.now).packet?.should be_true
        pair.client.update_packet_tx_time(pair.now)
        pair.client.write_stream(pair.buffer, id, Bytes.new(1000), pair.now).status.idle?.should be_true
        pair.now = pair.client.expiry.should_not(be_nil)
        pair.client.write_stream(pair.buffer, id, Bytes.new(1000), pair.now).packet?.should be_true
      end
    end
  end

  describe "#stats" do
    it "counts, and has no round-trip time before there is one" do
      pair = Pair.new
      stats = pair.client.stats
      stats.min_rtt.should be_nil
      stats.latest_rtt.should be_nil
      stats.slow_start_threshold.should be_nil
      stats.smoothed_rtt.should eq 333.milliseconds
      stats.packets_sent.should eq 0
      pair.handshake
      stats = pair.client.stats
      stats.min_rtt.should_not(be_nil).should be_close(2.milliseconds, 2.milliseconds)
      stats.latest_rtt.should_not(be_nil).should be > 0.seconds
      stats.rtt_variation.should be < 100.milliseconds
      stats.packets_sent.should be > 2
      stats.packets_received.should be > 2
      stats.bytes_sent.should be > 2400
      stats.bytes_received.should be > 1200
      stats.bytes_in_flight.should eq 0
      stats.congestion_window.should be > 10_000
      stats.packets_discarded.should eq 0
      pair.client.congestion_window_left.should eq stats.congestion_window
      pair.client.pto.should be < 1.second
      pair.destroy
    end
  end

  describe "#initiate_key_update" do
    it "changes the keys again and again, from both sides" do
      received = 0
      phases = [] of String
      client = Ngtcp2::Callbacks.new.on_log { |_, line| line[/pkt tx .* type=1RTT k=(\d)/, 1]?.try { |phase| phases << phase } }
      server = Ngtcp2::Callbacks.new.on_stream_data { |_, _, data| received += data.size }
      Pair.open(client, server) do |pair|
        id, back = pair.client.open_uni_stream, pair.server.open_uni_stream
        phases.clear
        6.times do |round|
          sender = round.even? ? pair.client : pair.server
          sender.initiate_key_update(pair.now)
          again = expect_raises(Ngtcp2::LibraryError) { sender.initiate_key_update(pair.now) }
          again.code.invalid_state?.should be_true
          pair.send(pair.client, id, Bytes.new(100))
          pair.send(pair.server, back, Bytes.new(100))
          # Both sides must have used the new keys for an acknowledged packet.
          pair.send(pair.client, id, Bytes.new(100))
          pair.settle
          # Keys can be changed again after three times the probe timeout. New
          # ones are prepared when writing.
          pair.now += 1_000_000_000
          pair.settle
        end
        # Two updates return to the same key phase.
        phases.chunks(&.itself).map(&.first).should eq %w(1 0 1 0 1 0)
        received.should eq 1200
        pair.client.stats.packets_discarded.should eq 0
        pair.server.stats.packets_discarded.should eq 0
      end
    end

    it "is not possible during the handshake" do
      pair = Pair.new
      expect_raises(Ngtcp2::LibraryError) { pair.client.initiate_key_update(pair.now) }.code.invalid_state?.should be_true
      pair.destroy
    end
  end

  describe "handshake" do
    it "goes through its stages" do
      events = [] of String
      client = Ngtcp2::Callbacks.new
        .on_rx_key { |_, level| events << "rx #{level}" }
        .on_tx_key { |_, level| events << "tx #{level}" }
        .on_handshake_completed { events << "completed" }
        .on_handshake_confirmed { events << "confirmed" }
      server_events = [] of String
      server = Ngtcp2::Callbacks.new
        .on_handshake_completed { server_events << "completed" }
        .on_handshake_confirmed { server_events << "confirmed" }
      pair = Pair.new(client, server)
      pair.client.handshake_completed?.should be_false
      pair.client.version.should be_nil
      pair.client.alpn.should be_nil
      pair.client.peer_certificate.should be_nil
      pair.client.remote_transport_params.should be_nil
      pair.client.server?.should be_false
      pair.handshake
      pair.server.server?.should be_true
      events.to_set.should eq Set{"rx Handshake", "tx Handshake", "rx OneRTT", "tx OneRTT", "completed", "confirmed"}
      events.last(2).should eq ["completed", "confirmed"]
      server_events.should eq ["completed", "confirmed"]
      pair.client.version.should eq Ngtcp2::QUIC_V1
      pair.destroy
    end

    it "speaks QUIC version 2" do
      Pair.open(version: Ngtcp2::QUIC_V2) do |pair|
        pair.client.version.should eq Ngtcp2::QUIC_V2
        pair.server.version.should eq Ngtcp2::QUIC_V2
      end
    end

    it "upgrades to a version both sides prefer" do
      settings = Ngtcp2::Settings.new
      settings.preferred_versions = [Ngtcp2::QUIC_V2, Ngtcp2::QUIC_V1]
      settings.available_versions = [Ngtcp2::QUIC_V2, Ngtcp2::QUIC_V1]
      Pair.open(client_settings: settings, server_settings: settings) do |pair|
        pair.client.version.should eq Ngtcp2::QUIC_V2
      end
    end

    it "exchanges transport parameters" do
      params = Fixtures.params
      params.initial_max_streams_uni = 7
      params.max_idle_timeout = 12.seconds
      params.grease_quic_bit = true
      params.disable_active_migration = true
      secret = Ngtcp2::TokenSecret.random
      id = Ngtcp2::ConnectionID.random
      Pair.open(server_params: params, reset_secret: secret, scid: id) do |pair|
        remote = pair.client.remote_transport_params.should_not(be_nil)
        remote.initial_max_streams_uni.should eq 7
        remote.max_idle_timeout.should eq 12.seconds
        remote.grease_quic_bit?.should be_true
        remote.disable_active_migration?.should be_true
        remote.stateless_reset_token.should eq secret.stateless_reset_token(id)
        remote.initial_source_connection_id.should eq id
        remote.original_destination_connection_id.should eq pair.client.original_destination_connection_id
        remote.retry_source_connection_id.should be_nil
        pair.server.local_transport_params.initial_max_streams_uni.should eq 7
        # Parameters of a connection can be used for another.
        Pair.open(server_params: pair.server.local_transport_params) { }
      end
    end

    it "sends tokens for the next connection" do
      tokens = [] of Bytes
      client = Ngtcp2::Callbacks.new.on_new_token { |_, token| tokens << token }
      Pair.open(client) do |pair|
        pair.server.submit_new_token("secret".to_slice)
        pair.settle
        tokens.should eq ["secret".to_slice]
        expect_raises(Ngtcp2::InvalidStateError) { pair.client.submit_new_token("x".to_slice) }
        expect_raises(ArgumentError) { pair.server.submit_new_token(Bytes.empty) }
      end
    end

    it "ignores tokens that could not be sent back" do
      tokens = [] of Bytes
      client = Ngtcp2::Callbacks.new.on_new_token { |_, token| tokens << token }
      Pair.open(client) do |pair|
        {513, 512, 1000}.each { |size| pair.server.submit_new_token(Bytes.new(size, 1)) }
        pair.settle
        tokens.map(&.size).should eq [512]
        Pair.new(token: tokens.first).destroy
      end
    end

    it "reports the versions a server offers instead" do
      offered = [] of UInt32
      callbacks = Ngtcp2::Callbacks.new.on_version_negotiation { |_, versions| offered = versions }
      path = Ngtcp2::Path.new(Pair::CLIENT_ADDRESS, Pair::SERVER_ADDRESS)
      client = Ngtcp2::Connection.client(tls: Fixtures.client_tls, server_name: "server.example", path: path,
        callbacks: callbacks, version: Ngtcp2::Packet::GREASE_VERSION)
      buffer, reply = Bytes.new(1200), Bytes.new(1200)
      size = client.write_packet(buffer).size
      request = Ngtcp2::Packet.decode_version_cid(buffer[0, size], 16).should_not(be_nil)
      request.negotiation_required?.should be_true
      size = Ngtcp2::Packet.write_version_negotiation(reply, request, {Ngtcp2::QUIC_V2, Ngtcp2::QUIC_V1})
      error = expect_raises(Ngtcp2::VersionNegotiationError) { client.read_packet(path, reply[0, size]) }
      Ngtcp2::CloseInfo.for(error).should be_nil
      offered.reject { |version| Ngtcp2.reserved_version?(version) }.should eq [Ngtcp2::QUIC_V2, Ngtcp2::QUIC_V1]
      client.destroy
    end
  end

  describe ".client" do
    path = Ngtcp2::Path.new(Pair::CLIENT_ADDRESS, Pair::SERVER_ADDRESS)
    tls = Fixtures.client_tls

    # ngtcp2 aborts the process for most of these.
    it "rejects impossible arguments" do
      expect_raises(ArgumentError, "Unsupported version") do
        Ngtcp2::Connection.client(tls: tls, server_name: "a", path: path, version: 5_u32)
      end
      expect_raises(ArgumentError, "at least 8 bytes") do
        Ngtcp2::Connection.client(tls: tls, server_name: "a", path: path, dcid: Ngtcp2::ConnectionID.random(7))
      end
      expect_raises(ArgumentError, "Token too long") do
        Ngtcp2::Connection.client(tls: tls, server_name: "a", path: path, token: Bytes.new(513))
      end
      params = Ngtcp2::TransportParams.new
      params.stateless_reset_token = Ngtcp2::StatelessResetToken.random
      expect_raises(ArgumentError, "Clients cannot send") do
        Ngtcp2::Connection.client(tls: tls, server_name: "a", path: path, transport_params: params)
      end
      settings = Ngtcp2::Settings.new
      settings.preferred_versions = {Ngtcp2::QUIC_V2}
      expect_raises(ArgumentError, "must include the version") do
        Ngtcp2::Connection.client(tls: tls, server_name: "a", path: path, settings: settings)
      end
      settings = Ngtcp2::Settings.new
      settings.available_versions = {Ngtcp2::QUIC_V2}
      expect_raises(ArgumentError, "must include the version") do
        Ngtcp2::Connection.client(tls: tls, server_name: "a", path: path, settings: settings)
      end
    end
  end

  describe ".server" do
    it "rejects impossible arguments" do
      pair = Pair.connected
      pair.client.write_packet(pair.buffer, pair.now)
      path = Ngtcp2::Path.new(Pair::SERVER_ADDRESS, Pair::CLIENT_ADDRESS)
      short = Ngtcp2::Packet.decode_short(Bytes[0x40, 1, 2, 3, 4, 5], 4).should_not(be_nil)
      expect_raises(ArgumentError, "Not an Initial packet") do
        Ngtcp2::Connection.server(tls: Fixtures.server_tls, header: short, path: path)
      end
      pair.destroy

      params = Fixtures.params
      params.preferred_address = Ngtcp2::PreferredAddress.new(Ngtcp2::ConnectionID.random, Ngtcp2::StatelessResetToken.random,
        ipv4: Pair::SERVER_ADDRESS)
      pair = Pair.new(server_params: params, scid: Ngtcp2::ConnectionID::EMPTY)
      expect_raises(ArgumentError, "requires a source connection ID") { pair.handshake }
      pair.destroy
    end
  end
end
