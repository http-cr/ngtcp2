require "../../spec_helper"

# Keeps its connection, so that the connection is part of a reference cycle once
# a callback refers to it.
private class Holder
  property pair : Pair?
end

@[NoInline]
private def abandon_pair(client_tls, server_tls, *, cycle : Bool) : Nil
  holder = Holder.new
  callbacks = Ngtcp2::Callbacks.new
  callbacks.on_stream_data { holder.pair.try &.now } if cycle
  pair = Pair.connected(server_callbacks: callbacks, client_tls: client_tls, server_tls: server_tls)
  holder.pair = pair
end

@[NoInline]
private def unconnected_client(callbacks) : Ngtcp2::Connection
  Ngtcp2::Connection.client(tls: Fixtures.client_tls, server_name: "server.example",
    path: Ngtcp2::Path.new(Pair::CLIENT_ADDRESS, Pair::SERVER_ADDRESS), callbacks: callbacks, transport_params: Fixtures.params)
end

describe Ngtcp2::Connection do
  describe "#destroy" do
    it "can be repeated, and makes every method raise" do
      pair = Pair.connected
      pair.destroy
      pair.destroy
      client, buffer = pair.client, pair.buffer
      client.destroyed?.should be_true
      path = Ngtcp2::Path.new(Pair::CLIENT_ADDRESS, Pair::SERVER_ADDRESS)
      expect_raises(Ngtcp2::DestroyedError) { client.read_packet(path, buffer) }
      expect_raises(Ngtcp2::DestroyedError) { client.write_packet(buffer) }
      expect_raises(Ngtcp2::DestroyedError) { client.write_stream(buffer, 0, buffer) }
      expect_raises(Ngtcp2::DestroyedError) { client.write_datagram(buffer, buffer) }
      expect_raises(Ngtcp2::DestroyedError) { client.write_close(buffer, Ngtcp2::CloseInfo.transport(:no_error)) }
      expect_raises(Ngtcp2::DestroyedError) { client.handle_expiry }
      expect_raises(Ngtcp2::DestroyedError) { client.expiry }
      expect_raises(Ngtcp2::DestroyedError) { client.pto }
      expect_raises(Ngtcp2::DestroyedError) { client.keep_alive_timeout = 1.second }
      expect_raises(Ngtcp2::DestroyedError) { client.send_quantum }
      expect_raises(Ngtcp2::DestroyedError) { client.send_path }
      expect_raises(Ngtcp2::DestroyedError) { client.update_packet_tx_time }
      expect_raises(Ngtcp2::DestroyedError) { client.open_bidi_stream }
      expect_raises(Ngtcp2::DestroyedError) { client.open_uni_stream }
      expect_raises(Ngtcp2::DestroyedError) { client.shutdown_stream(0, 0) }
      expect_raises(Ngtcp2::DestroyedError) { client.extend_max_offset(1) }
      expect_raises(Ngtcp2::DestroyedError) { client.extend_max_streams_bidi(1) }
      expect_raises(Ngtcp2::DestroyedError) { client.max_data_left }
      expect_raises(Ngtcp2::DestroyedError) { client.max_datagram_size }
      expect_raises(Ngtcp2::DestroyedError) { client.unacknowledged_bytes(0) }
      expect_raises(Ngtcp2::DestroyedError) { client.path }
      expect_raises(Ngtcp2::DestroyedError) { client.migrate(path) }
      expect_raises(Ngtcp2::DestroyedError) { client.local_address = Pair::CLIENT_ADDRESS }
      expect_raises(Ngtcp2::DestroyedError) { client.source_connection_ids }
      expect_raises(Ngtcp2::DestroyedError) { client.active_destination_connection_ids }
      expect_raises(Ngtcp2::DestroyedError) { client.handshake_completed? }
      expect_raises(Ngtcp2::DestroyedError) { client.remote_close }
      expect_raises(Ngtcp2::DestroyedError) { client.stats }
      expect_raises(Ngtcp2::DestroyedError) { client.remote_transport_params }
      expect_raises(Ngtcp2::DestroyedError) { client.initiate_key_update }
      expect_raises(Ngtcp2::DestroyedError) { client.alpn }
      expect_raises(Ngtcp2::DestroyedError) { client.peer_certificate }
      expect_raises(Ngtcp2::DestroyedError) { client.early_data_status }
      expect_raises(Ngtcp2::DestroyedError) { client.session_resumed? }
      client.local_close.should be_nil
      client.inspect.should contain "destroyed"
    end

    it "takes effect after the callback that calls it" do
      events = 0
      server = Ngtcp2::Callbacks.new.on_stream_data do |connection|
        events += 1
        connection.destroy
        connection.destroyed?.should be_true
        expect_raises(Ngtcp2::DestroyedError) { connection.open_uni_stream }
      end
      server.on_stream_close { events += 1 }
      pair = Pair.connected(server_callbacks: server)
      # Returns as if nothing happened.
      pair.send(pair.client, pair.client.open_uni_stream, "x".to_slice, fin: true)
      events.should eq 1
      pair.server.destroyed?.should be_true
      pair.destroy
    end

    it "can be called from callbacks of write_packet, and of the handshake" do
      client = Ngtcp2::Callbacks.new.on_tx_key(&.destroy)
      pair = Pair.new(client)
      pair.exchange
      pair.client.destroyed?.should be_true
      pair.destroy
    end

    it "frees all memory", tags: "memory" do
      client_tls, server_tls = Fixtures.client_tls, Fixtures.server_tls
      growth = NativeHeap.growth(100) do
        Pair.connected(client_tls: client_tls, server_tls: server_tls).destroy
      end
      # Each pair is more than 100 KB.
      growth.should be < 500_000
    end
  end

  describe "garbage collection" do
    {false, true}.each do |cycle|
      it "frees abandoned connections #{cycle ? "in" : "without"} reference cycles", tags: "memory" do
        client_tls, server_tls = Fixtures.client_tls, Fixtures.server_tls
        growth = NativeHeap.growth(200) { abandon_pair(client_tls, server_tls, cycle: cycle) }
        # A few may remain visible to the conservative collector.
        growth.should be < 5_000_000
      end
    end

    it "does not free what a connection still needs" do
      alpns = [] of String?
      callbacks = Ngtcp2::Callbacks.new.on_handshake_completed { |connection| alpns << connection.alpn }
      client = unconnected_client(callbacks)
      Garbage.churn
      # The contexts, their callbacks and all arguments are garbage unless the
      # connections keep them.
      pair = Pair.new(callbacks, callbacks, client_tls: Fixtures.client_tls, server_tls: Fixtures.server_tls)
      pair.client.write_packet(pair.buffer, pair.now).packet?.should be_true
      client.write_packet(pair.buffer).packet?.should be_true
      client.destroy
      pair.destroy

      pair = Pair.new(callbacks, callbacks)
      pair.transmit(from_client: true)
      Garbage.churn
      pair.handshake
      alpns.should eq ["spec", "spec"]
      pair.destroy
    end

    it "does not break callbacks of connections whose finalizer runs" do
      ended = 0
      callbacks = Ngtcp2::Callbacks.new.on_qlog { |_, _, fin| ended += 1 if fin }
      20.times { unconnected_client(callbacks) }
      Garbage.churn
      # The trace of a connection that is gone cannot be delivered.
      ended.should eq 0
    end
  end

  describe "exceptions in callbacks" do
    it "are raised by the method that caused the event" do
      server = Ngtcp2::Callbacks.new
      server.on_stream_data { raise IndexError.new("oops") }
      events = 0
      server.on_stream_close { events += 1 }
      pair = Pair.connected(server_callbacks: server)
      error = expect_raises(Ngtcp2::CallbackError, "Callback raised IndexError: oops") do
        pair.send(pair.client, pair.client.open_uni_stream, "x".to_slice, fin: true)
      end
      error.cause.should be_a(IndexError)
      events.should eq 0

      # The connection can still be closed properly.
      size = pair.server.write_close(pair.buffer, Ngtcp2::CloseInfo.for(error).should_not(be_nil), pair.now)
      expect_raises(Ngtcp2::DrainingError) do
        pair.deliver(false, Pair::Datagram.new(pair.buffer[0, size].dup, pair.server.send_path, :not_ect))
      end
      pair.client.remote_close.should_not(be_nil).transport_error.should eq Ngtcp2::TransportErrorCode::InternalError
      pair.client.remote_close.should_not(be_nil).reason.should be_empty
      pair.destroy
    end

    it "are raised from inside of TLS" do
      client = Ngtcp2::Callbacks.new
      client.on_tx_key { |_, level| raise "no #{level}" if level.handshake? }
      pair = Pair.new(client)
      expect_raises(Ngtcp2::CallbackError, "no Handshake") { pair.handshake }
      pair.destroy
    end

    it "forbid reading, writing and timers inside of callbacks" do
      Pair.open do |outer|
        {
          ->(connection : Ngtcp2::Connection) { connection.read_packet(connection.path, Bytes.new(30)); nil },
          ->(connection : Ngtcp2::Connection) { connection.write_packet(Bytes.new(1200)); nil },
          ->(connection : Ngtcp2::Connection) { connection.write_close(Bytes.new(1200), Ngtcp2::CloseInfo.transport(:no_error)); nil },
          ->(connection : Ngtcp2::Connection) { connection.handle_expiry; nil },
          ->(connection : Ngtcp2::Connection) { connection.initiate_key_update; nil },
        }.each do |action|
          server = Ngtcp2::Callbacks.new.on_stream_open { |connection| action.call(connection) }
          pair = Pair.connected(server_callbacks: server)
          error = expect_raises(Ngtcp2::CallbackError) { pair.send(pair.client, pair.client.open_uni_stream, "x".to_slice) }
          error.cause.should be_a(Ngtcp2::InvalidStateError)
          pair.destroy
        end
        outer.client.destroyed?.should be_false
      end
    end

    it "allow opening streams inside of callbacks" do
      ids = [] of Int64
      server = Ngtcp2::Callbacks.new.on_handshake_completed { |connection| ids << connection.open_uni_stream }
      Pair.open(server_callbacks: server) { }
      ids.should eq [3]
    end
  end

  describe "time" do
    it "never runs backwards for ngtcp2, which would abort the process" do
      Pair.open do |pair|
        pair.client.write_packet(pair.buffer, 0_u64)
        pair.client.handle_expiry(1_u64)
        pair.client.update_packet_tx_time(1_u64)
        pair.send(pair.client, pair.client.open_uni_stream, "x".to_slice)
      end
    end
  end

  describe "tracing" do
    it "writes a qlog trace up to its end, and debug lines" do
      qlog, ended, lines = IO::Memory.new, 0, [] of String
      client = Ngtcp2::Callbacks.new
        .on_qlog { |_, data, fin| qlog.write(data); ended += 1 if fin }
        .on_log { |_, line| lines << line }
      Pair.open(client) { ended.should eq 0 }
      ended.should eq 1
      qlog.to_s.should contain ":packet_sent"
      lines.size.should be > 10
      lines.first.should start_with "I0"
      lines.none?(&.ends_with?('\n')).should be_true
    end

    it "rejects connection queries and defers destroy during the initial qlog callback" do
      saw_invalid = false
      client_callbacks = Ngtcp2::Callbacks.new.on_qlog do |connection, _, _|
        unless saw_invalid
          expect_raises(Ngtcp2::InvalidStateError, "initialized") { connection.stats }
          expect_raises(Ngtcp2::InvalidStateError, "initialized") { connection.original_destination_connection_id }
          saw_invalid = true
        end
      end
      pair = Pair.new(client_callbacks)
      saw_invalid.should be_true
      pair.destroy

      destroyed_in_qlog = false
      destroy_callbacks = Ngtcp2::Callbacks.new.on_qlog do |connection, _, _|
        unless destroyed_in_qlog
          destroyed_in_qlog = true
          connection.destroy
        end
      end
      connection = unconnected_client(destroy_callbacks)
      destroyed_in_qlog.should be_true
      connection.destroyed?.should be_true
      connection.destroy

      # Raising in the first qlog callback and destroying in the final qlog
      # callback during cleanup must not double-free.
      saw_final_qlog = false
      failing_callbacks = Ngtcp2::Callbacks.new.on_qlog do |conn, _, fin|
        if fin
          saw_final_qlog = true
          conn.destroy
        else
          raise "qlog boom"
        end
      end
      expect_raises(Ngtcp2::CallbackError, "qlog boom") { unconnected_client(failing_callbacks) }
      saw_final_qlog.should be_true
    end
  end
end
