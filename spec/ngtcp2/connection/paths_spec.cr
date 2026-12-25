require "../../spec_helper"

private alias PathEvent = {Ngtcp2::Path, Ngtcp2::PathValidationResult, Ngtcp2::Path?}

describe Ngtcp2::Connection do
  describe "paths" do
    it "reports the path in use" do
      Pair.open do |pair|
        pair.client.path.should eq Ngtcp2::Path.new(Pair::CLIENT_ADDRESS, Pair::SERVER_ADDRESS)
        pair.client.send_path.should eq pair.client.path
        pair.server.path.should eq Ngtcp2::Path.new(Pair::SERVER_ADDRESS, Pair::CLIENT_ADDRESS)
        pair.client.path_max_udp_payload_size.should be >= 1200
      end
    end

    # The arguments of the first callback used to be mixed up, so that it jumped
    # to an address from uninitialized memory.
    it "follows a client whose address changes" do
      began, ended = [] of {Ngtcp2::Path, Ngtcp2::Path?}, [] of PathEvent
      server = Ngtcp2::Callbacks.new
        .on_begin_path_validation { |_, path, fallback| began << {path, fallback} }
        .on_path_validation { |_, path, result, fallback| ended << {path, result, fallback} }
      Pair.open(server_callbacks: server) do |pair|
        old = pair.server.path
        pair.nat = Socket::IPAddress.new("127.0.0.1", 50_000)
        pair.send(pair.client, pair.client.open_uni_stream, "x".to_slice)
        pair.settle
        new = Ngtcp2::Path.new(Pair::SERVER_ADDRESS, Socket::IPAddress.new("127.0.0.1", 50_000))
        began.first.should eq({new, old})
        ended.should eq [{new, Ngtcp2::PathValidationResult::Success, old}]
        pair.server.path.should eq new
      end
    end

    {false, true}.each do |immediately|
      it "migrates #{immediately ? "immediately" : "after validating the path"}" do
        began, ended = [] of {Ngtcp2::Path, Ngtcp2::Path?}, [] of PathEvent
        client = Ngtcp2::Callbacks.new
          .on_begin_path_validation { |_, path, fallback| began << {path, fallback} }
          .on_path_validation { |_, path, result, fallback| ended << {path, result, fallback} }
        Pair.open(client) do |pair|
          old = pair.client.path
          new = Ngtcp2::Path.new(Socket::IPAddress.new("127.0.0.1", 41_000), Pair::SERVER_ADDRESS)
          cid = pair.client.destination_connection_id
          immediately ? pair.client.migrate_immediately(new, pair.now) : pair.client.migrate(new, pair.now)
          pair.client.path.should eq(immediately ? new : old)
          pair.settle
          began.first[0].should eq new
          ended.map(&.[0..1]).should eq [{new, Ngtcp2::PathValidationResult::Success}]
          pair.client.path.should eq new
          pair.client.send_path.should eq new
          pair.server.path.remote.port.should eq 41_000
          # So that observers cannot link the paths.
          pair.client.destination_connection_id.should_not eq cid
        end
      end
    end

    it "reports a path that does not work" do
      ended = [] of PathEvent
      client = Ngtcp2::Callbacks.new.on_path_validation { |_, path, result, fallback| ended << {path, result, fallback} }
      Pair.open(client) do |pair|
        old = pair.client.path
        new = Ngtcp2::Path.new(Socket::IPAddress.new("127.0.0.1", 41_000), Pair::SERVER_ADDRESS)
        pair.client.migrate(new, pair.now)
        pair.drop = ->(_from_client : Bool, _data : Bytes) { pair.client.send_path == new }
        while ended.empty?
          pair.exchange
          pair.fire_timers
        end
        ended.first[0..1].should eq({new, Ngtcp2::PathValidationResult::Failure})
        pair.client.path.should eq old
      end
    end

    it "can only be changed by clients, and not during the handshake" do
      pair = Pair.new
      new = Ngtcp2::Path.new(Socket::IPAddress.new("127.0.0.1", 41_000), Pair::SERVER_ADDRESS)
      expect_raises(Ngtcp2::LibraryError) { pair.client.migrate(new, pair.now) }.code.invalid_state?.should be_true
      pair.handshake
      expect_raises(Ngtcp2::InvalidStateError) { pair.server.migrate(new, pair.now) }
      expect_raises(Ngtcp2::InvalidStateError) { pair.server.migrate_immediately(new, pair.now) }
      pair.destroy
    end

    it "accepts the actual local address later" do
      Pair.open do |pair|
        actual = Socket::IPAddress.new("127.0.0.9", 40_000)
        pair.client.local_address = actual
        pair.client.path.should eq Ngtcp2::Path.new(actual, Pair::SERVER_ADDRESS)
        pair.client.send_path.local.should eq actual
      end
    end

    it "moves to the preferred address of the server" do
      preferred = Socket::IPAddress.new("127.0.0.2", 4434)
      id = Ngtcp2::ConnectionID.random
      params = Fixtures.params
      params.preferred_address = Ngtcp2::PreferredAddress.new(id, Ngtcp2::StatelessResetToken.random, ipv4: preferred)
      seen = nil
      client = Ngtcp2::Callbacks.new.on_select_preferred_address do |connection, address|
        seen = address
        address.ipv4.try { |ip| Ngtcp2::Path.new(connection.path.local, ip) }
      end
      Pair.open(client, server_params: params) do |pair|
        address = seen.should_not(be_nil)
        address.ipv4.should eq preferred
        address.ipv6.should be_nil
        address.connection_id.should eq id
        pair.server.source_connection_ids.should contain id
        pair.client.path.remote.should eq preferred
        pair.server.path.local.should eq preferred
      end
    end

    it "stays if the client declines the preferred address" do
      params = Fixtures.params
      params.preferred_address = Ngtcp2::PreferredAddress.new(Ngtcp2::ConnectionID.random, Ngtcp2::StatelessResetToken.random,
        ipv6: Socket::IPAddress.new("::1", 4434))
      seen = [] of Socket::IPAddress?
      client = Ngtcp2::Callbacks.new.on_select_preferred_address { |_, address| seen << address.ipv6; nil }
      Pair.open(client, server_params: params) do |pair|
        seen.should eq [Socket::IPAddress.new("::1", 4434)]
        pair.client.path.remote.should eq Pair::SERVER_ADDRESS
      end
    end
  end

  describe "connection IDs" do
    it "can be empty on both sides" do
      received = nil
      server = Ngtcp2::Callbacks.new.on_stream_data { |_, _, data| received = String.new(data) }
      empty = Ngtcp2::ConnectionID::EMPTY
      Pair.open(server_callbacks: server, client_scid: empty, scid: empty, reset_secret: Ngtcp2::TokenSecret.random) do |pair|
        pair.send(pair.client, pair.client.open_uni_stream, "x".to_slice)
        received.should eq "x"
        pair.client.destination_connection_id.should eq empty
        pair.server.source_connection_ids.should eq [empty]
        pair.server.active_destination_connection_ids.should eq [{empty, nil}]
      end
    end

    it "are issued with tokens derived from the secret" do
      secret = Ngtcp2::TokenSecret.random
      statuses = [] of {Ngtcp2::ConnectionIDStatus, UInt64, Ngtcp2::ConnectionID, Ngtcp2::StatelessResetToken?}
      removed = [] of Ngtcp2::ConnectionID
      client = Ngtcp2::Callbacks.new.on_connection_id_status { |_, status, sequence, id, token| statuses << {status, sequence, id, token} }
      server = Ngtcp2::Callbacks.new.on_connection_id_removed { |_, id| removed << id }
      first = Ngtcp2::ConnectionID.random(10)
      Pair.open(client, server, scid: first, reset_secret: secret) do |pair|
        pair.client.original_destination_connection_id.should eq pair.server.original_destination_connection_id
        ids = pair.server.source_connection_ids
        ids.size.should eq 8
        ids.should contain first
        ids.all? { |id| id.size == 10 }.should be_true
        pair.client.destination_connection_id.should eq first
        pair.client.active_destination_connection_ids.should eq [{first, secret.stateless_reset_token(first)}]

        pair.client.migrate_immediately(Ngtcp2::Path.new(Socket::IPAddress.new("127.0.0.1", 41_000), Pair::SERVER_ADDRESS), pair.now)
        pair.settle
        second = pair.client.destination_connection_id
        ids.should contain second
        statuses.should contain({Ngtcp2::ConnectionIDStatus::Activate, 0_u64, first, secret.stateless_reset_token(first)})
        statuses.should contain({Ngtcp2::ConnectionIDStatus::Activate, 7_u64, second, secret.stateless_reset_token(second)})
        statuses.any? { |status| status[0].deactivate? && status[2] == first }.should be_true
        until removed.includes?(first)
          pair.fire_timers
          pair.settle
        end
        pair.server.source_connection_ids.should_not contain first
      end
    end

    # The token used to be read even if there is none.
    it "have random tokens without a secret, except the first" do
      tokens = [] of Ngtcp2::StatelessResetToken?
      client = Ngtcp2::Callbacks.new.on_connection_id_status { |_, _, _, _, token| tokens << token }
      Pair.open(client) do |pair|
        tokens.should eq [nil]
        pair.client.migrate_immediately(Ngtcp2::Path.new(Socket::IPAddress.new("127.0.0.1", 41_000), Pair::SERVER_ADDRESS), pair.now)
        token = pair.client.active_destination_connection_ids.last[1].should_not(be_nil)
        token.bytes.to_set.size.should be > 4
      end
    end

    it "can be generated by a callback" do
      generated = {} of Ngtcp2::ConnectionID => Ngtcp2::StatelessResetToken
      server = Ngtcp2::Callbacks.new.on_new_connection_id do |_, size|
        id, token = Ngtcp2::ConnectionID.random(size), Ngtcp2::StatelessResetToken.random
        generated[id] = token
        {id, token}
      end
      Pair.open(server_callbacks: server) do |pair|
        generated.size.should eq 7
        pair.server.source_connection_ids.to_set.superset_of?(generated.keys.to_set).should be_true
        pair.client.migrate_immediately(Ngtcp2::Path.new(Socket::IPAddress.new("127.0.0.1", 41_000), Pair::SERVER_ADDRESS), pair.now)
        id, token = pair.client.active_destination_connection_ids.find! { |entry| generated.has_key?(entry[0]) }
        token.should eq generated[id]
      end
    end

    it "must have the requested size" do
      server = Ngtcp2::Callbacks.new.on_new_connection_id { {Ngtcp2::ConnectionID.random(4), Ngtcp2::StatelessResetToken.random} }
      pair = Pair.new(server_callbacks: server)
      expect_raises(Ngtcp2::CallbackError, "4 bytes instead of 16") { pair.handshake }
      pair.destroy
    end
  end

  it "marks packets for ECN as long as the marks arrive" do
    {true, false}.each do |arrive|
      Pair.open do |pair|
        marks = [] of Ngtcp2::ECN
        client_path, server_path = pair.client.path, pair.server.path
        data = Bytes.new(100_000)
        id = pair.client.open_bidi_stream
        until data.empty?
          pair.now += 1_000_000
          result = pair.client.write_stream(pair.buffer, id, data, pair.now)
          data += result.stream_bytes || 0
          if result.packet?
            marks << result.ecn
            pair.server.read_packet(server_path, pair.buffer[0, result.size], pair.now, ecn: arrive ? result.ecn : Ngtcp2::ECN::NotECT)
          else
            pair.fire_timers
          end
          while (result = pair.server.write_packet(pair.buffer, pair.now)).packet?
            pair.client.read_packet(client_path, pair.buffer[0, result.size], pair.now)
          end
        end
        marks.last.should eq(arrive ? Ngtcp2::ECN::ECT0 : Ngtcp2::ECN::NotECT)
      end
    end
  end
end
