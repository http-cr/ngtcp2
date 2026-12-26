require "../../spec_helper"

private def collect(received : IO::Memory) : Ngtcp2::Callbacks
  Ngtcp2::Callbacks.new.on_stream_data do |connection, id, data|
    received.write(data)
    connection.extend_max_stream_offset(id, data.size)
    connection.extend_max_offset(data.size)
  end
end

private def reliable_params : Ngtcp2::TransportParams
  params = Fixtures.params
  params.reset_stream_at = true
  params
end

private def pattern(size : Int32) : Bytes
  Bytes.new(size) { |index| (index &* 7 &+ index // 251).to_u8! }
end

describe Ngtcp2::Connection do
  describe "streams" do
    it "carries data in both directions beyond the initial windows" do
      to_server, to_client = IO::Memory.new, IO::Memory.new
      Pair.open(collect(to_client), collect(to_server)) do |pair|
        id = pair.client.open_bidi_stream
        id.should eq 0
        pair.send(pair.client, id, pattern(700_000), fin: true)
        pair.send(pair.server, id, pattern(500_001), fin: true)
        pair.settle
        to_server.to_slice.should eq pattern(700_000)
        to_client.to_slice.should eq pattern(500_001)
      end
    end

    it "reports opening, data with offsets, the end, and closing" do
      events = [] of String
      server = Ngtcp2::Callbacks.new
        .on_stream_open { |_, id| events << "open #{id}" }
        .on_stream_data { |_, id, data, fin, offset, early| events << "data #{id} #{String.new(data)} #{fin} #{offset} #{early}" }
        .on_stream_close { |_, id, receiving, sending| events << "close #{id} #{receiving.inspect} #{sending.inspect}" }
      Pair.open(server_callbacks: server) do |pair|
        id = pair.client.open_uni_stream
        id.should eq 2
        pair.send(pair.client, id, "hello".to_slice)
        pair.send(pair.client, id, "world".to_slice)
        pair.send(pair.client, id, Bytes.empty, fin: true)
        pair.settle
      end
      events.should eq ["open 2", "data 2 hello false 0 false", "data 2 world false 5 false", "data 2  true 10 false", "close 2 nil nil"]
    end

    it "gives callbacks a read-only view of the data" do
      read_only = nil
      server = Ngtcp2::Callbacks.new.on_stream_data { |_, _, data| read_only = data.read_only? }
      Pair.open(server_callbacks: server) do |pair|
        pair.send(pair.client, pair.client.open_uni_stream, "x".to_slice)
      end
      read_only.should be_true
    end

    it "passes the connection itself to callbacks" do
      seen = [] of Ngtcp2::Connection
      callbacks = Ngtcp2::Callbacks.new.on_handshake_completed { |connection| seen << connection }
      Pair.open(callbacks, callbacks) do |pair|
        seen.size.should eq 2
        seen.any?(&.same?(pair.client)).should be_true
        seen.any?(&.same?(pair.server)).should be_true
      end
    end

    it "reports acknowledged offsets and sizes" do
      acked = [] of {Int64, UInt64, UInt64}
      client = Ngtcp2::Callbacks.new.on_stream_data_acked { |_, id, offset, size| acked << {id, offset, size} }
      Pair.open(client) do |pair|
        id = pair.client.open_uni_stream
        pair.send(pair.client, id, Bytes.new(100))
        pair.settle
        pair.send(pair.client, id, Bytes.new(23))
        pair.settle
      end
      acked.should eq [{2_i64, 0_u64, 100_u64}, {2_i64, 100_u64, 23_u64}]
    end

    # The arguments of this callback used to be mixed up, which made the error
    # code a pointer.
    {0_u64, 0x10c_u64, 0x4141414141_u64, Ngtcp2::MAX_VARINT}.each do |code|
      it "reports a reset with error code 0x#{code.to_s(16)}" do
        resets = [] of {Int64, UInt64, UInt64}
        closed = [] of {UInt64?, UInt64?}
        server = Ngtcp2::Callbacks.new
          .on_stream_reset { |_, id, final_size, error_code| resets << {id, final_size, error_code} }
          .on_stream_close { |_, _, receiving, sending| closed << {receiving, sending} }
        Pair.open(server_callbacks: server) do |pair|
          id = pair.client.open_uni_stream
          pair.send(pair.client, id, Bytes.new(10))
          pair.client.shutdown_stream_write(id, code)
          pair.settle
          resets.should eq [{id, 10_u64, code}]
          closed.should eq [{code, nil}]
        end
      end
    end

    describe "with partial delivery" do
      if Ngtcp2.reset_stream_at?
        it "delivers the beginning of a stream that is reset, even if it was lost" do
          events = [] of String
          server = Ngtcp2::Callbacks.new
            .on_stream_data { |_, id, data, fin| events << "data #{id} #{String.new(data)} #{fin}" }
            .on_stream_reset { |_, id, final_size, code| events << "reset #{id} #{final_size} #{code}" }
            .on_stream_close { |_, _, receiving| events << "close #{receiving}" }
          Pair.open(server_callbacks: server, client_params: reliable_params, server_params: reliable_params) do |pair|
            pair.client.remote_transport_params.try(&.reset_stream_at?).should be_true
            pair.server.remote_transport_params.try(&.reset_stream_at?).should be_true
            pair.drop = ->(_from_client : Bool, _data : Bytes) { true }
            id = pair.client.open_uni_stream
            pair.send(pair.client, id, "header and more".to_slice)
            pair.client.shutdown_stream_write(id, 42, reliable_size: 6)
            pair.drop = nil
            pair.settle
            events.should eq ["data 2 header false", "reset 2 15 42", "close 42"]
          end
        end

        it "tells the final size of streams that are not read" do
          sizes = [] of UInt64?
          server = Ngtcp2::Callbacks.new.on_stream_close { |connection, id| sizes << connection.received_stream_bytes(id) }
          Pair.open(server_callbacks: server) do |pair|
            id = pair.client.open_uni_stream
            pair.send(pair.client, id, Bytes.new(100))
            pair.server.received_stream_bytes(id).should eq 100
            pair.server.shutdown_stream_read(id, 1)
            pair.send(pair.client, id, Bytes.new(23), fin: true)
            pair.settle
            sizes.should eq [123]
            pair.server.received_stream_bytes(id).should eq 0
          end
        end

        it "can take the promise back, but not extend it" do
          received = IO::Memory.new
          codes = [] of UInt64
          server = collect(received).on_stream_reset { |_, _, _, code| codes << code }
          Pair.open(server_callbacks: server, client_params: reliable_params, server_params: reliable_params) do |pair|
            pair.drop = ->(_from_client : Bool, _data : Bytes) { true }
            id = pair.client.open_uni_stream
            pair.send(pair.client, id, "header and more".to_slice)
            pair.client.shutdown_stream_write(id, 1, reliable_size: 6)
            pair.client.shutdown_stream_write(id, 2, reliable_size: 2)
            pair.client.shutdown_stream_write(id, 3, reliable_size: 4)
            pair.drop = nil
            pair.settle
            received.to_s.should eq "he"
            codes.should eq [1]
          end
        end

        it "refuses to promise what was not written" do
          Pair.open(client_params: reliable_params, server_params: reliable_params) do |pair|
            id = pair.client.open_uni_stream
            pair.send(pair.client, id, "four".to_slice)
            error = expect_raises(Ngtcp2::LibraryError) { pair.client.shutdown_stream_write(id, 1, reliable_size: 5) }
            error.code.invalid_argument?.should be_true
          end
        end
      else
        it "is not available" do
          Pair.open { |pair| pair.client.received_stream_bytes(0).should be_nil }
          expect_raises(Ngtcp2::IncompatibleLibraryError, "NGTCP2_BUNDLED=1") { reliable_params }
        end
      end

      it "needs the permission of the peer" do
        Pair.open do |pair|
          pair.client.remote_transport_params.try(&.reset_stream_at?).should be_false
          id = pair.client.open_uni_stream
          pair.send(pair.client, id, "header".to_slice)
          error = expect_raises(Ngtcp2::LibraryError) { pair.client.shutdown_stream_write(id, 1, reliable_size: 6) }
          error.code.invalid_state?.should be_true
          pair.client.shutdown_stream_write(id, 1, reliable_size: 0)
        end
      end
    end

    it "asks the peer to stop sending" do
      stopped = [] of {Int64, UInt64}
      resets = 0
      client = Ngtcp2::Callbacks.new.on_stop_sending { |_, id, code| stopped << {id, code} }
      server = Ngtcp2::Callbacks.new.on_stream_reset { resets += 1 }
      Pair.open(client, server) do |pair|
        id = pair.client.open_bidi_stream
        pair.send(pair.client, id, Bytes.new(10))
        pair.server.shutdown_stream_read(id, 77)
        pair.settle
        stopped.should eq [{id, 77_u64}]
        # The other direction still works.
        pair.send(pair.server, id, "still here".to_slice)
        pair.client.write_stream(pair.buffer, id, "x".to_slice, pair.now).status.stream_shut_write?.should be_true
      end
    end

    it "gives up both directions" do
      stopped, reset = nil, nil
      server = Ngtcp2::Callbacks.new
        .on_stop_sending { |_, _, code| stopped = code }
        .on_stream_reset { |_, _, _, code| reset = code }
      Pair.open(server_callbacks: server) do |pair|
        id = pair.client.open_bidi_stream
        pair.send(pair.client, id, Bytes.new(10))
        pair.client.shutdown_stream(id, 5)
        pair.settle
      end
      {stopped, reset}.should eq({5_u64, 5_u64})
    end

    it "does nothing when shutting down or extending streams that are gone" do
      Pair.open do |pair|
        pair.client.shutdown_stream(400, 1)
        pair.client.shutdown_stream_read(400, 1)
        pair.client.shutdown_stream_write(400, 1)
        id = pair.client.open_uni_stream
        pair.send(pair.client, id, Bytes.empty, fin: true)
        pair.settle
        pair.server.extend_max_stream_offset(id, 100)
        pair.exchange.should eq 0
      end
    end

    it "limits the number of streams until the peer extends it" do
      bidi, uni = [] of UInt64, [] of UInt64
      client = Ngtcp2::Callbacks.new
        .on_extend_max_local_streams_bidi { |_, total| bidi << total }
        .on_extend_max_local_streams_uni { |_, total| uni << total }
      Pair.open(client) do |pair|
        bidi.clear
        uni.clear
        pair.client.streams_bidi_left.should eq 16
        16.times { pair.client.open_bidi_stream }
        pair.client.open_bidi_stream?.should be_nil
        expect_raises(Ngtcp2::StreamLimitError) { pair.client.open_bidi_stream }
        16.times { pair.client.open_uni_stream }
        pair.client.streams_uni_left.should eq 0
        pair.client.open_uni_stream?.should be_nil
        expect_raises(Ngtcp2::StreamLimitError) { pair.client.open_uni_stream }

        pair.server.extend_max_streams_bidi(2)
        pair.server.extend_max_streams_uni(3)
        pair.settle
        bidi.should eq [18]
        uni.should eq [19]
        pair.client.streams_bidi_left.should eq 2
        pair.client.streams_uni_left.should eq 3
        pair.client.open_bidi_stream.should eq 64
      end
    end

    it "tells which side opens a stream" do
      Pair.open do |pair|
        pair.client.local_stream?(0).should be_true
        pair.server.local_stream?(0).should be_false
        pair.client.local_stream?(3).should be_false
        Ngtcp2.bidi_stream?(0).should be_true
        Ngtcp2.bidi_stream?(3).should be_false
      end
    end

    it "stops at the flow control limits until they are extended" do
      stream_limits, limits = [] of {Int64, UInt64}, [] of UInt64
      client = Ngtcp2::Callbacks.new
        .on_extend_max_stream_data { |_, id, total| stream_limits << {id, total} }
        .on_extend_max_data { |_, total| limits << total }
      params = Fixtures.params
      params.initial_max_stream_data_uni = 1000
      params.initial_max_data = 1500
      Pair.open(client, server_params: params) do |pair|
        limits.clear
        id = pair.client.open_uni_stream
        pair.client.max_stream_data_left(id).should eq 1000
        pair.client.max_data_left.should eq 1500
        result = pair.client.write_stream(pair.buffer, id, Bytes.new(1200), pair.now)
        result.stream_bytes.should eq 1000
        result.packet?.should be_true
        pair.deliver(true, pair.datagram(pair.client, result))
        blocked = pair.client.write_stream(pair.buffer, id, Bytes.new(1), pair.now)
        blocked.status.stream_data_blocked?.should be_true
        blocked.stream_bytes.should be_nil

        pair.server.extend_max_stream_offset(id, 1000)
        pair.server.extend_max_offset(1200)
        pair.settle
        stream_limits.should eq [{id, 2000_u64}]
        limits.should eq [2700]
        pair.client.max_stream_data_left(id).should eq 1000
      end
    end

    it "reports writing to a stream that does not exist" do
      Pair.open do |pair|
        pair.client.write_stream(pair.buffer, 4, "x".to_slice, pair.now).status.stream_not_found?.should be_true
        expect_raises(ArgumentError, "Invalid stream ID") { pair.client.write_stream(pair.buffer, -1, "x".to_slice, pair.now) }
      end
    end
  end

  describe "#write_stream" do
    it "gathers chunks, and takes the end of the stream only with all data" do
      received = IO::Memory.new
      Pair.open(server_callbacks: collect(received)) do |pair|
        id = pair.client.open_uni_stream
        chunks = [pattern(600), Bytes.empty, pattern(900)]
        first = pair.client.write_stream(pair.buffer, id, chunks, pair.now, fin: true)
        first.fin?.should be_false
        taken = first.stream_bytes.should_not(be_nil)
        taken.should be > 600
        taken.should be < 1500
        pair.deliver(true, pair.datagram(pair.client, first))
        rest = chunks[2] + (taken - 600)
        last = pair.client.write_stream(pair.buffer, id, {rest}, pair.now, fin: true)
        last.fin?.should be_true
        pair.deliver(true, pair.datagram(pair.client, last))
        pair.settle
        received.to_slice.should eq pattern(600) + pattern(900)
      end
    end

    it "rejects too many chunks" do
      Pair.open do |pair|
        expect_raises(ArgumentError, "Too many chunks") do
          pair.client.write_stream(pair.buffer, 0, Array.new(17, Bytes.new(1)), pair.now)
        end
      end
    end

    it "sends an empty last frame" do
      Pair.open do |pair|
        id = pair.client.open_uni_stream
        result = pair.client.write_stream(pair.buffer, id, Bytes.empty, pair.now, fin: true)
        {result.status, result.stream_bytes, result.fin?}.should eq({Ngtcp2::WriteStatus::Packet, 0, true})
      end
    end

    it "packs several streams into one packet" do
      received = {} of Int64 => String
      server = Ngtcp2::Callbacks.new.on_stream_data { |_, id, data| received[id] = String.new(data) }
      Pair.open(server_callbacks: server) do |pair|
        first, second = pair.client.open_uni_stream, pair.client.open_uni_stream
        one = pair.client.write_stream(pair.buffer, first, "one".to_slice, pair.now, more: true)
        {one.status, one.size, one.stream_bytes}.should eq({Ngtcp2::WriteStatus::More, 0, 3})
        two = pair.client.write_stream(pair.buffer, second, "two".to_slice, pair.now, more: true, fin: true)
        {two.status, two.fin?}.should eq({Ngtcp2::WriteStatus::More, true})
        packet = pair.client.write_packet(pair.buffer, pair.now)
        packet.packet?.should be_true
        pair.deliver(true, pair.datagram(pair.client, packet))
        received.should eq({first => "one", second => "two"})
      end
    end

    it "only allows what ngtcp2 does while a packet is incomplete" do
      Pair.open do |pair|
        client = pair.client
        first, second = client.open_uni_stream, client.open_uni_stream
        client.write_stream(pair.buffer, first, "one".to_slice, pair.now, more: true).status.more?.should be_true

        expect_raises(Ngtcp2::InvalidStateError, "incomplete") { client.read_packet(client.path, Bytes.new(50), pair.now) }
        expect_raises(Ngtcp2::InvalidStateError, "incomplete") { client.handle_expiry(pair.now) }
        expect_raises(Ngtcp2::InvalidStateError, "incomplete") { client.open_uni_stream }
        expect_raises(Ngtcp2::InvalidStateError, "incomplete") { client.extend_max_offset(1) }
        expect_raises(Ngtcp2::InvalidStateError, "another buffer") { client.write_packet(Bytes.new(1452), pair.now) }
        client.shutdown_stream_write(second, 1)
        client.write_stream(pair.buffer, second, "x".to_slice, pair.now, more: true).status.stream_shut_write?.should be_true
        client.write_packet(pair.buffer, pair.now).packet?.should be_true
        client.extend_max_offset(1)
      end
    end

    it "pads a packet" do
      Pair.open do |pair|
        id = pair.client.open_uni_stream
        pair.client.write_stream(pair.buffer, id, "x".to_slice, pair.now, padding: true).size.should be >= 1200
        pair.client.write_stream(pair.buffer, id, "x".to_slice, pair.now).size.should be < 100
      end
    end

    it "rejects small buffers" do
      Pair.open do |pair|
        expect_raises(ArgumentError, "Buffer too small") { pair.client.write_packet(Bytes.new(1199), pair.now) }
      end
    end
  end

  describe "stream data" do
    # ngtcp2 only stores pointers, which the garbage collector does not see.
    it "is kept alive until it is acknowledged" do
      received = IO::Memory.new
      Pair.open(server_callbacks: collect(received)) do |pair|
        id = pair.client.open_uni_stream
        pair.drop = ->(from_client : Bool, _data : Bytes) { from_client }
        14.times { |index| pair.send(pair.client, id, Bytes.new(1000, 'A'.ord.to_u8 + index)) }
        pair.client.unacknowledged_bytes(id).should be >= 8000
        sent = pair.client.unacknowledged_bytes(id)
        Garbage.churn
        pair.drop = nil
        until received.size == sent
          pair.fire_timers
          pair.settle
        end
        pair.client.unacknowledged_bytes(id).should eq 0
        received.to_slice.each_with_index { |byte, index| byte.should eq 'A'.ord + index // 1000 }
      end
    end

    it "is released step by step, and when the stream closes" do
      Pair.open do |pair|
        id = pair.client.open_bidi_stream
        pair.client.unacknowledged_bytes(id).should eq 0
        pair.send(pair.client, id, Bytes.new(500))
        pair.client.unacknowledged_bytes(id).should eq 500
        pair.settle
        pair.client.unacknowledged_bytes(id).should eq 0
        pair.drop = ->(_from_client : Bool, _data : Bytes) { true }
        pair.send(pair.client, id, Bytes.new(300))
        pair.drop = nil
        pair.client.unacknowledged_bytes(id).should eq 300
        pair.client.shutdown_stream(id, 1)
        pair.settle
        pair.client.unacknowledged_bytes(id).should eq 0
      end
    end
  end

  describe "#lost_stream_packets" do
    it "counts the packets with data of a stream that were lost" do
      Pair.open do |pair|
        id, other = pair.client.open_bidi_stream, pair.client.open_bidi_stream
        pair.client.lost_stream_packets(id).should eq 0
        pair.drop = ->(_from_client : Bool, _data : Bytes) { true }
        pair.send(pair.client, id, "x".to_slice)
        pair.drop = nil
        # Acknowledged packets after it tell that it was lost.
        5.times { pair.send(pair.client, other, "x".to_slice) }
        pair.settle
        pair.client.lost_stream_packets(id).should eq 1
        pair.client.lost_stream_packets(other).should eq 0
        pair.client.unacknowledged_bytes(id).should eq 0
        pair.client.lost_stream_packets(400).should eq 0
      end
    end
  end

  describe "datagrams" do
    it "are delivered, acknowledged and reported as lost" do
      received = [] of {String, Bool}
      acked, lost = [] of UInt64, [] of UInt64
      client = Ngtcp2::Callbacks.new
        .on_datagram_acked { |_, id| acked << id }
        .on_datagram_lost { |_, id| lost << id }
      server = Ngtcp2::Callbacks.new.on_datagram { |_, data, early| received << {String.new(data), early} }
      Pair.open(client, server) do |pair|
        {"one", "two"}.each_with_index do |text, index|
          pair.drop = ->(_from_client : Bool, _data : Bytes) { index == 0 }
          result = pair.client.write_datagram(pair.buffer, text.to_slice, pair.now, id: 41_u64 + index)
          result.datagram_accepted?.should be_true
          pair.deliver(true, pair.datagram(pair.client, result))
        end
        pair.settle
        received.should eq [{"two", false}]
        acked.should eq [42]
        lost.should eq [41]
      end
    end

    it "fit up to the announced size" do
      size = 0
      server = Ngtcp2::Callbacks.new.on_datagram { |_, data| size = data.size }
      Pair.open(server_callbacks: server) do |pair|
        limit = pair.client.max_datagram_size.should_not(be_nil)
        limit.should be >= 1150
        result = pair.client.write_datagram(pair.buffer, {Bytes.new(100), Bytes.new(limit - 100)}, pair.now)
        result.datagram_accepted?.should be_true
        pair.deliver(true, pair.datagram(pair.client, result))
        size.should eq limit
        # A few bytes are kept in reserve for longer packet numbers.
        pair.client.write_datagram(pair.buffer, Bytes.new(limit + 8), pair.now).datagram_accepted?.should be_false
      end
    end

    it "respect the limit of the peer" do
      params = Fixtures.params
      params.max_datagram_frame_size = 60
      Pair.open(server_params: params) do |pair|
        pair.client.max_datagram_size.should eq 58
        pair.client.write_datagram(pair.buffer, Bytes.new(58), pair.now).datagram_accepted?.should be_true
        error = expect_raises(Ngtcp2::LibraryError) { pair.client.write_datagram(pair.buffer, Bytes.new(60), pair.now) }
        error.code.invalid_argument?.should be_true
      end
    end

    it "respect tiny limits of the peer" do
      (1..70).each do |limit|
        params = Fixtures.params
        params.max_datagram_frame_size = limit
        Pair.open(server_params: params) do |pair|
          size = pair.client.max_datagram_size
          if limit == 1
            size.should be_nil
          else
            size = size.should_not(be_nil)
            size.should be >= limit - 3
            pair.client.write_datagram(pair.buffer, Bytes.new(size), pair.now).datagram_accepted?.should be_true
          end
        end
      end
    end

    it "are refused if the peer does not support them" do
      params = Fixtures.params
      params.max_datagram_frame_size = 0
      Pair.open(server_params: params) do |pair|
        pair.client.max_datagram_size.should be_nil
        error = expect_raises(Ngtcp2::LibraryError) { pair.client.write_datagram(pair.buffer, Bytes.new(1), pair.now) }
        error.code.invalid_state?.should be_true
        # Not fatal.
        pair.send(pair.client, pair.client.open_uni_stream, "x".to_slice)
      end
    end

    it "share packets with streams" do
      datagram, stream = nil, nil
      server = Ngtcp2::Callbacks.new
        .on_datagram { |_, data| datagram = String.new(data) }
        .on_stream_data { |_, _, data| stream = String.new(data) }
      Pair.open(server_callbacks: server) do |pair|
        id = pair.client.open_uni_stream
        pair.client.write_datagram(pair.buffer, "d".to_slice, pair.now, more: true).status.more?.should be_true
        result = pair.client.write_stream(pair.buffer, id, "s".to_slice, pair.now)
        pair.deliver(true, pair.datagram(pair.client, result))
        {datagram, stream}.should eq({"d", "s"})
      end
    end
  end
end
